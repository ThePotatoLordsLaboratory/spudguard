//! Tests of the sanitized printable report: input rules, redaction and its counter, bounds, the
//! clock-ordering banner, escaping, the document's shape and the opt-in route with its headers.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;

fn case_input() -> Value {
    json!({
        "schema": EXPORT_SCHEMA, "scope": "sanitized_case_report", "report_id": "case-0042",
        "generated_at_unix": 1_700_000_000u64, "title": "Brute force on the backup host",
        "case_reference": "evt-1234", "severity": "high",
        "summary": "Repeated failed sign-ins, then one success.",
        "findings": [{"code": "ssh.bruteforce", "severity": "high", "text": "41 failed sign-ins in 5 minutes."}],
        "evidence_counts": [{"kind": "alert", "count": 41}, {"kind": "flow", "count": 7}],
        "timeline": {"clock_ordering": "uncertain", "entries": [
            {"sequence": 2, "at_unix": 1_700_000_100u64, "text": "One sign-in succeeded."},
            {"sequence": 1, "at_unix": 1_700_000_050u64, "text": "Failed sign-ins began."}
        ]},
        "obligations": [{"kind": "rollback", "status": "open", "text": "Restore the previous sshd settings if the change misbehaves."},
                        {"kind": "recovery", "status": "unknown", "text": "Rotate the affected account's keys."}]
    })
}

fn status_input() -> Value {
    json!({
        "schema": EXPORT_SCHEMA, "scope": "sanitized_status_report", "report_id": "status_2026-12-09",
        "generated_at_unix": 1_700_000_000u64, "title": "Daily status",
        "status_items": [{"label": "Manager", "state": "ok"}, {"label": "Gateway", "state": "not_qualified", "detail": "No receipt yet."}]
    })
}

fn with(mut v: Value, pointer: &str, new: Value) -> Value {
    match v.pointer_mut(pointer) {
        Some(slot) => *slot = new,
        None => {
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            v.pointer_mut(parent).unwrap().as_object_mut().unwrap().insert(key.into(), new);
        }
    }
    v
}

fn render(v: &Value) -> std::result::Result<ExportDocument, &'static str> {
    input_from_bytes(&serde_json::to_vec(v).unwrap()).and_then(|i| render_document(&i)).map_err(|e| e.code())
}

fn applied(html: &str) -> u32 {
    let at = html.find("data-redactions-applied=\"").unwrap() + "data-redactions-applied=\"".len();
    html[at..].split('"').next().unwrap().parse().unwrap()
}

#[test]
fn a_case_report_is_a_self_contained_offline_document() {
    let doc = render(&case_input()).unwrap();
    let html = &doc.html;
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.len() <= MAX_EXPORT_HTML_BYTES);
    let lower = html.to_ascii_lowercase();
    for banned in ["<script", "<link", "<img", "<iframe", "<form", "<object", "<embed", "<a ", "src=", "href=", "http://", "https://", "@import", "url("] {
        assert!(!lower.contains(banned), "{banned}");
    }
    assert_eq!(lower.matches("<style>").count(), 1);
    assert!(html.contains("@media print") && html.contains("@page{margin:16mm}") && html.contains("break-inside:avoid"));
    assert!(html.contains(PRIVATE_NOTICE));
    assert!(html.contains("Sanitized case report") && html.contains("evt-1234") && html.contains("ssh.bruteforce"));
    assert!(html.contains("Restore the previous sshd settings") && html.contains("Rollback") && html.contains("Recovery"));
    assert_eq!(applied(html), 0);
    // The timeline keeps the recorded sequence and says the clock order is uncertain.
    assert!(html.contains("clock_ordering: uncertain"));
    assert!(html.find("Failed sign-ins began").unwrap() < html.find("One sign-in succeeded").unwrap());
    assert!(html.contains("(clock not proven)"));
    assert!(!html.contains("truncated_at_bound") && !doc.truncated_at_display_bound);
}

#[test]
fn the_inline_style_is_exactly_what_the_policy_hashes() {
    for c in ['&', '<', '>', '"', '\''] {
        assert!(!STYLE.contains(c), "{c}");
    }
    let html = render(&case_input()).unwrap().html;
    let inner = html.split("<style>").nth(1).unwrap().split("</style>").next().unwrap();
    assert_eq!(inner, STYLE);
    let hash = format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(Sha256::digest(inner.as_bytes())));
    assert!(export_csp().contains(&format!("style-src {hash};")));
    assert!(html.contains(&format!("content=\"{}\"", meta_csp())));
    assert!(!export_csp().contains("unsafe-inline") && export_csp().starts_with("default-src 'none'"));
    for part in ["base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"] {
        assert!(export_csp().contains(part));
    }
}

#[test]
fn sensitive_text_is_redacted_and_counted() {
    let input = with(
        with(
            with(case_input(), "/summary", json!("Seen from 10.0.0.0 and 172.16.0.0, v6 fe80::1, mac aa:bb:cc:dd:ee:ff.")),
            "/findings/0/text",
            json!("Header Authorization: Bearer abcdef0123456789xyz and api_key=zzz and token=abc."),
        ),
        "/obligations/0/text",
        json!("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY----- then fix /etc/ssh/sshd_config"),
    );
    let doc = render(&input).unwrap();
    let html = &doc.html;
    for leaked in ["10.0.0.0", "172.16.0.0", "fe80::1", "aa:bb:cc:dd:ee:ff", "abcdef0123456789xyz", "zzz", "=abc", "OPENSSH", "/etc/ssh"] {
        assert!(!html.contains(leaked), "{leaked}");
    }
    // Two IPv4, one IPv6, one MAC, three secrets, one key, one path.
    assert_eq!((doc.redactions.ip, doc.redactions.mac, doc.redactions.secret, doc.redactions.key, doc.redactions.path), (3, 1, 3, 1, 1));
    assert_eq!(doc.redactions.total(), 9);
    assert_eq!(applied(html), 9);
    assert!(html.contains("redactions_applied: 9"));
    assert!(html.contains("[redacted-ip]") && html.contains("[redacted-mac]") && html.contains("[redacted-secret]"));
    assert!(html.contains("[redacted-key]") && html.contains("[redacted-path]"));
}

#[test]
fn bounds_are_shown_never_hidden() {
    // Producer flags.
    let flagged = with(with(with(case_input(), "/truncated_at_bound", json!(true)), "/incomplete", json!(true)), "/incomplete_reasons", json!(["store_busy"]));
    let html = render(&flagged).unwrap().html;
    assert!(html.contains("truncated_at_bound") && html.contains("Truncated at a bound.") && html.contains("store_busy"));
    assert!(html.contains("<code>incomplete</code>"));
    // Display bounds: too many timeline entries and an over-long sentence.
    // Neon Pass 1 #7: every entry carries a time, and sequence_only must withhold it.
    let entries: Vec<Value> =
        (0..(MAX_TIMELINE as u64 + 5)).map(|i| json!({"sequence": i, "at_unix": 1_700_000_050u64, "text": format!("entry {i}")})).collect();
    let long = with(
        with(case_input(), "/timeline", json!({"clock_ordering": "sequence_only", "entries": entries})),
        "/summary",
        json!("x".repeat(MAX_TEXT_CHARS + 10)),
    );
    let doc = render(&long).unwrap();
    assert!(doc.truncated_at_display_bound);
    assert!(doc.html.contains("This document cut lists or sentences at its display bounds"));
    assert!(doc.html.contains(&format!("entry {}", MAX_TIMELINE - 1)) && !doc.html.contains(&format!("entry {}", MAX_TIMELINE)));
    assert!(doc.html.contains("clock_ordering: sequence_only") && doc.html.contains("no clock times are shown"));
    assert!(!doc.html.contains("reported time"));
    let withheld = crate::logic::format_time(Some(1_700_000_050.0));
    assert!(!doc.html.contains(&withheld) && !doc.html.contains("1700000050"), "{withheld}");
    // The same time is shown under `uncertain` (case_input), so the check above can fail.
    assert!(render(&case_input()).unwrap().html.contains(&withheld));
    assert!(doc.html.contains(&format!("{}…", "x".repeat(MAX_TEXT_CHARS))));
}

#[test]
fn markup_in_the_input_is_escaped() {
    let input = with(with(case_input(), "/title", json!("<script>alert(1)</script>")), "/findings/0/text", json!("\"><img src=x onerror=alert(1)>"));
    let html = render(&input).unwrap().html;
    assert!(!html.contains("<script>") && !html.contains("<img"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && html.contains("&quot;&gt;&lt;img"));
}

#[test]
fn a_status_report_renders() {
    let html = render(&status_input()).unwrap().html;
    assert!(html.contains("Sanitized status report") && html.contains("Not qualified") && html.contains("No receipt yet."));
    assert!(html.contains("<title>SpudGuard report status_2026-12-09</title>"));
}

#[test]
fn input_outside_the_allowlist_is_refused_whole() {
    let refused = |v: Value| render(&v).unwrap_err();
    assert_eq!(refused(with(case_input(), "/schema", json!("v2"))), "export_input_unsupported");
    assert_eq!(refused(with(case_input(), "/scope", json!("raw_case_dump"))), "export_input_unsupported");
    let mut extra = case_input();
    extra["raw_log"] = json!("everything");
    assert_eq!(refused(extra), "export_input_format");
    assert_eq!(refused(with(case_input(), "/report_id", json!("../etc"))), "export_input_format");
    assert_eq!(refused(with(case_input(), "/report_id", json!("a\"b"))), "export_input_format");
    assert_eq!(refused(with(case_input(), "/severity", json!("apocalyptic"))), "export_input_unsupported");
    assert_eq!(refused(with(case_input(), "/timeline/clock_ordering", json!("causal"))), "export_input_unsupported");
    assert_eq!(refused(with(case_input(), "/timeline/entries/1/sequence", json!(2))), "export_input_contradiction");
    assert_eq!(refused(with(case_input(), "/incomplete_reasons", json!(["x"]))), "export_input_contradiction");
    assert_eq!(refused(with(case_input(), "/case_reference", Value::Null)), "export_input_format");
    assert_eq!(refused(with(status_input(), "/status_items", json!([]))), "export_input_format");
    assert_eq!(refused(with(case_input(), "/obligations/0/kind", json!("forget"))), "export_input_unsupported");
    // Neon Pass 1 #5: required text of hidden characters only is blank.
    for (pointer, hidden) in [
        ("/title", "\u{200b}\u{feff}"),
        ("/summary", " \u{2060} "),
        ("/findings/0/text", "\u{200d}"),
        ("/timeline/entries/0/text", "\u{202e}\t"),
        ("/obligations/0/text", "\u{feff}"),
    ] {
        assert_eq!(refused(with(case_input(), pointer, json!(hidden))), "export_input_format", "{pointer}");
    }
    assert_eq!(refused(with(status_input(), "/status_items/0/label", json!("\u{200b}"))), "export_input_format");
    // Strict JSON limits: floats, over-long strings, oversize files.
    assert_eq!(refused(with(case_input(), "/generated_at_unix", json!(1.5))), "export_input_bound");
    assert_eq!(refused(with(case_input(), "/summary", json!("y".repeat(3000)))), "export_input_bound");
    assert_eq!(input_from_bytes(&vec![b' '; MAX_EXPORT_INPUT_BYTES + 1]).unwrap_err().code(), "export_input_bound");
    assert_eq!(input_from_bytes(b"{\"schema\": \"x\", \"schema\": \"y\"}").unwrap_err().code(), "export_input_bound");
}

#[test]
fn response_headers_are_strict_and_the_file_name_is_plain() {
    let headers = response_headers("case-0042");
    let get = |n: &str| headers.iter().find(|(k, _)| *k == n).map(|(_, v)| v.clone()).unwrap();
    assert_eq!(get("cache-control"), "no-store, private");
    assert_eq!(get("pragma"), "no-cache");
    assert_eq!(get("referrer-policy"), "no-referrer");
    assert_eq!(get("x-content-type-options"), "nosniff");
    assert_eq!(get("content-disposition"), "inline; filename=\"spudguard-report-case-0042.html\"");
    assert_eq!(get("content-security-policy"), export_csp());
    let odd = response_headers("a\"; filename=x.exe");
    assert!(odd.iter().any(|(k, v)| *k == "content-disposition" && v == "inline; filename=\"spudguard-report-report.html\""));
}

// ------------------------------------------------------------------ the route

const TOKEN: &str = "tttttttttttttttttttttttttttttttttttttttttttt";

fn router(input: Option<std::path::PathBuf>) -> axum::Router {
    let config = crate::api::Config { printable_export_input: input, ..Default::default() };
    let api = crate::api::Api {
        config: Arc::new(config),
        cases: Arc::new(crate::cases::Unconfigured),
        telemetry: Arc::new(crate::telemetry::NoFeeds),
        clock: Arc::new(|| 1_700_000_200.0),
    };
    crate::server::router(api, TOKEN.into(), "127.0.0.1:8080".parse().unwrap()).unwrap()
}

async fn get(app: &axum::Router, path: &str) -> (u16, axum::http::HeaderMap, String) {
    let req = axum::http::Request::builder()
        .uri(path)
        .header("host", "127.0.0.1:8080")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    (parts.status.as_u16(), parts.headers, String::from_utf8_lossy(&bytes).into_owned())
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn write(dir: &tempfile::TempDir, name: &str, body: &[u8], mode: u32) -> std::path::PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[tokio::test]
async fn the_route_is_off_by_default() {
    let app = router(None);
    let (status, headers, body) = get(&app, ROUTE).await;
    assert_eq!((status, body.as_str()), (404, "not_found"));
    assert_eq!(headers.get("content-security-policy").unwrap(), crate::server::CSP);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
}

#[tokio::test]
async fn the_configured_route_serves_the_document_with_its_own_headers() {
    let dir = private_dir();
    let input = with(case_input(), "/summary", json!("From 192.168.0.0 with token=secretvalue"));
    let app = router(Some(write(&dir, "export.json", &serde_json::to_vec(&input).unwrap(), 0o600)));
    let (status, headers, body) = get(&app, ROUTE).await;
    assert_eq!(status, 200);
    assert!(body.starts_with("<!DOCTYPE html>") && !body.contains("192.168.0.0") && !body.contains("secretvalue"));
    assert_eq!(applied(&body), 2);
    let h = |n: &str| headers.get(n).unwrap().to_str().unwrap().to_owned();
    assert_eq!(h("content-security-policy"), export_csp());
    assert_eq!(h("cache-control"), "no-store, private");
    assert_eq!(h("pragma"), "no-cache");
    assert_eq!(h("referrer-policy"), "no-referrer");
    assert_eq!(h("x-content-type-options"), "nosniff");
    assert_eq!(h("x-frame-options"), "DENY");
    assert_eq!(h("content-type"), "text/html; charset=utf-8");
    assert_eq!(h("content-disposition"), "inline; filename=\"spudguard-report-case-0042.html\"");
    // A query is refused; other pages keep the console's own headers.
    assert_eq!(get(&app, &format!("{ROUTE}?x=1")).await.0, 400);
    let (_, other, _) = get(&app, "/api/v1/overview").await;
    assert_eq!(other.get("content-security-policy").unwrap(), crate::server::CSP);
    assert_eq!(other.get("referrer-policy").unwrap(), crate::server::REFERRER_POLICY);
    assert!(other.get("content-disposition").is_none() && other.get("pragma").is_none());
    // Without the bearer token nothing is served.
    let req = axum::http::Request::builder().uri(ROUTE).header("host", "127.0.0.1:8080").body(axum::body::Body::empty()).unwrap();
    assert_eq!(app.clone().oneshot(req).await.unwrap().status().as_u16(), 401);
}

#[tokio::test]
async fn unsafe_missing_or_invalid_inputs_fail_closed() {
    let dir = private_dir();
    let good = serde_json::to_vec(&case_input()).unwrap();
    let open = write(&dir, "open.json", &good, 0o644);
    let target = write(&dir, "target.json", &good, 0o600);
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let bad = write(&dir, "bad.json", b"{\"schema\": 1}", 0o600);
    let big = write(&dir, "big.json", &vec![b' '; MAX_EXPORT_INPUT_BYTES + 1], 0o600);
    for (path, code) in [
        (dir.path().join("absent.json"), "export_input_missing"),
        (open, "export_input_unreadable"),
        (link, "export_input_unreadable"),
        (big, "export_input_unreadable"),
        (std::path::PathBuf::from("relative.json"), "export_input_unreadable"),
        (bad, "export_input_format"),
    ] {
        let (status, headers, body) = get(&router(Some(path.clone())), ROUTE).await;
        assert_eq!((status, body.as_str()), (503, code), "{}", path.display());
        assert_eq!(headers.get("content-security-policy").unwrap(), crate::server::CSP);
        assert!(headers.get("content-disposition").is_none());
    }
}
