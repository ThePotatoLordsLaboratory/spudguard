use axum::{Router, body::Bytes, extract::{State, Request}, http::StatusCode,
    middleware::{self, Next}, response::{Html, IntoResponse, Response}, routing::{get, post}};
use serde::Deserialize;
use std::{path::{Path, PathBuf}, sync::{Arc, Mutex}, time::{Duration, Instant}};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower_http::{limit::RequestBodyLimitLayer, set_header::SetResponseHeaderLayer};
use axum::http::{HeaderName, HeaderValue};

const SOCKET: &str = "/run/spudguard-passkey-submit.sock";
const PENDING: &str = "/run/spudguard-approval/pending.json";
/// Longer than the relay unit's limit, so its answer is not lost to a frontend timeout.
const SUBMIT_SECONDS: u64 = 22;
/// Requests a minute for the page, its script and `/pending` together.
const READS_PER_MINUTE: u32 = 120;
/// `/assertion` requests a minute, a budget of its own so page loads cannot use it up.
const ASSERTIONS_PER_MINUTE: u32 = 20;
/// The listener's limits: a few connections for one owner's phone behind one proxy; a request
/// has long enough for an assertion's wait on the node.
fn listener_limits() -> spud_console::listener::Limits {
    spud_console::listener::Limits {
        max_connections: 16,
        idle: Duration::from_secs(30),
        request: Duration::from_secs(SUBMIT_SECONDS + 8),
        write_stall: Duration::from_secs(20),
        max_request_bytes: 16 * 1024,
    }
}
const CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";
/// The security headers of every answer: the router's, and the HTTP engine's own to a request it
/// cannot read, which never reaches the router.
const SECURITY_HEADERS: [(&str, &str); 5] = [("content-security-policy", CSP), ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"), ("referrer-policy", "no-referrer"),
    ("permissions-policy", "publickey-credentials-get=(self), publickey-credentials-create=(self)")];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config { origin: String }
#[derive(Clone)]
struct App {
    origin: String,
    host: String,
    /// The window's start, and the reads and assertions taken in it.
    budget: Arc<Mutex<(Instant, u32, u32)>>,
    /// One assertion at a time: a second is refused at once, never queued.
    assertion: Arc<tokio::sync::Semaphore>,
    /// The pending export ([`PENDING`]; tests use a private file).
    pending: Arc<PathBuf>,
    /// The node's submit socket ([`SOCKET`]; tests use their own).
    socket: Arc<PathBuf>,
}
impl App {
    fn new(origin: String, host: String) -> Self {
        App { origin, host, budget: Arc::new(Mutex::new((Instant::now(), 0, 0))), assertion: Arc::new(tokio::sync::Semaphore::new(1)), pending: Arc::new(PathBuf::from(PENDING)), socket: Arc::new(PathBuf::from(SOCKET)) }
    }
}
fn host(origin: &str) -> Option<&str> {
    let h = origin.strip_prefix("https://")?;
    (h.len() <= 253 && h.contains('.') && h.split('.').all(|l| !l.is_empty() && l.len() <= 63
        && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))).then_some(h)
}
async fn guard(State(app): State<App>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    if headers.get_all("host").iter().count() != 1
        || headers.get("host").and_then(|h| h.to_str().ok()) != Some(app.host.as_str())
        || headers.get_all("origin").iter().count() > 1
        || headers.get("origin").is_some_and(|o| o.to_str().ok() != Some(app.origin.as_str()))
        || (req.method() == "POST" && headers.get("origin").and_then(|o| o.to_str().ok()) != Some(app.origin.as_str())) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let is_assertion = req.uri().path() == "/assertion";
    let allowed = app.budget.lock().is_ok_and(|mut b| {
        if b.0.elapsed() >= Duration::from_secs(60) { *b = (Instant::now(), 0, 0); }
        if is_assertion {
            b.2 = b.2.saturating_add(1); b.2 <= ASSERTIONS_PER_MINUTE
        } else {
            b.1 = b.1.saturating_add(1); b.1 <= READS_PER_MINUTE
        }
    });
    if !allowed { return StatusCode::TOO_MANY_REQUESTS.into_response(); }
    // An assertion waits for admission and the firewall change on the node.
    let limit = if req.uri().path() == "/assertion" { SUBMIT_SECONDS + 2 } else { 5 };
    match tokio::time::timeout(Duration::from_secs(limit), next.run(req)).await {
        Ok(r) => r, Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}
fn pending(app: &App) -> Option<serde_json::Value> {
    let (raw, _) = spud_store::fs::read_trusted_config(&app.pending, 65536).ok()?;
    // Strict parsing rejects duplicate keys and floats before serde conversion.
    let v = spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::MANIFEST).ok()?;
    let v: serde_json::Value = serde_json::from_str(&spud_proto::canonical(&v).ok()?).ok()?;
    (v.get("origin")?.as_str()? == app.origin).then_some(v)
}
async fn request(State(app): State<App>) -> Response {
    match pending(&app) {
        Some(v) => axum::Json(v).into_response(),
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assertion { credential_id: String, signature: String, authenticator_data: String, client_data_json: String }
fn submission(p: &serde_json::Value, body: &[u8]) -> Option<Vec<u8>> {
    if body.len() > 8192 { return None; }
    let v = spud_proto::strict::parse(body, &spud_proto::strict::Limits::MANIFEST).ok()?;
    let a: Assertion = serde_json::from_str(&spud_proto::canonical(&v).ok()?).ok()?;
    let pin = p.get("credentials")?.as_array()?.iter().find(|c| c.get("credential_id").and_then(|v| v.as_str()) == Some(&a.credential_id))?;
    let received = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    serde_json::to_vec(&serde_json::json!({"manifest":p.get("manifest")?,"approval":{
        "manifest_digest":p.get("digest")?,"received_at":received,"envelope":{
            "alg":"webauthn-es256","key_id":pin.get("id")?,"signature":a.signature,
            "authenticator_data":a.authenticator_data,"client_data_json":a.client_data_json
        }}})).ok()
}
async fn submit(State(app): State<App>, body: Bytes) -> Response {
    // One at a time, before anything is read or sent; held until the node's answer or the limit.
    let Ok(_one) = app.assertion.clone().try_acquire_owned() else {
        return (StatusCode::TOO_MANY_REQUESTS, "Another approval is being sent. Wait for its result, then look again.").into_response();
    };
    let Some(p) = pending(&app) else { return StatusCode::SERVICE_UNAVAILABLE.into_response() };
    let Some(raw) = submission(&p, &body) else { return StatusCode::BAD_REQUEST.into_response() };
    let result = tokio::time::timeout(Duration::from_secs(SUBMIT_SECONDS), async {
        let mut socket = tokio::net::UnixStream::connect(app.socket.as_path()).await?;
        socket.write_all(&raw).await?;
        socket.shutdown().await?;
        let mut reply = Vec::new();
        socket.take(257).read_to_end(&mut reply).await?;
        Ok::<Vec<u8>, std::io::Error>(reply)
    }).await;
    match result {
        Ok(Ok(reply)) => match outcome(&reply) {
            Some(text) => (StatusCode::OK, text).into_response(),
            None if refused(&reply) => (StatusCode::SERVICE_UNAVAILABLE, "The node refused this request. Nothing was changed by it.").into_response(),
            None => (StatusCode::SERVICE_UNAVAILABLE, UNKNOWN).into_response(),
        },
        _ => (StatusCode::SERVICE_UNAVAILABLE, UNKNOWN).into_response(),
    }
}
const UNKNOWN: &str = "The result is unknown. Check lease-status on the node before trying again.";
/// The node's refusal codes that only its checks before the firewall change give. The relay passes
/// on the applier's errors too, and many of those (`activation_unverified`, `release_unverified`,
/// `dispatch_write_uncertain`, `nft_commit_uncertain`) come after the change was sent to the
/// firewall. So only a code listed here may be shown as "nothing was changed".
const REFUSED_BEFORE_ANY_CHANGE: [&str; 26] = [
    "approval_digest_mismatch", "approval_expired_or_changed", "bridge_single_lease_busy", "cap_daily_budget", "cap_incident_gap",
    "cap_incidents_per_day", "cap_lab_leases", "cap_lease_seconds", "cap_manifest_rate", "cap_node_concurrency", "cap_node_holds",
    "counter_replay", "document_confirmation_required", "document_pending", "executor_frozen", "guardian_or_node_unready",
    "identity_mismatch", "identity_read_failed", "manifest_replayed", "passkey_invalid", "registry_or_policy_mismatch",
    "registry_pending", "signature_invalid", "target_not_in_registry", "unknown_key", "writer_busy",
];
/// A whole line with a refusal from before any change. Anything else, also a code this build does
/// not know or a line that was cut off, may have had effects.
fn refused(reply: &[u8]) -> bool {
    reply.strip_suffix(b"\n").is_some_and(|code| REFUSED_BEFORE_ANY_CHANGE.iter().any(|c| c.as_bytes() == code))
}
/// Only the node's exact success lines become success. Nothing is echoed to the browser.
fn outcome(reply: &[u8]) -> Option<&'static str> {
    match reply {
        b"Activate: active_unverified; readback verified\n" => Some("Quarantine started and the firewall was read back."),
        b"Renew: active_unverified; readback verified\n" => Some("Lease renewed and the firewall was read back."),
        b"Release: released_verified; readback verified\n" => Some("Quarantine released and the firewall was read back."),
        _ => None,
    }
}
fn router(app: App) -> Router {
    let mut r = Router::new().route("/", get(|| async { Html(include_str!("page.html")) }))
        .route("/ceremony.js", get(|| async { ([("content-type", "text/javascript; charset=utf-8")], include_str!("ceremony.js")) }))
        .route("/pending", get(request)).route("/assertion", post(submit))
        .layer(RequestBodyLimitLayer::new(8192)).layer(middleware::from_fn_with_state(app.clone(), guard)).with_state(app);
    for (name, value) in SECURITY_HEADERS {
        r = r.layer(SetResponseHeaderLayer::overriding(HeaderName::from_static(name), HeaderValue::from_static(value)));
    }
    r
}
async fn serve(listener: tokio::net::TcpListener, app: App) -> std::io::Result<()> {
    axum::serve(spud_console::listener::Limited::new(listener, listener_limits(), &SECURITY_HEADERS), router(app)).await
}
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let (raw, _) = spud_store::fs::read_trusted_config(Path::new("/etc/spudguard/approval.toml"), 4096)?;
    let cfg: Config = toml::from_str(std::str::from_utf8(&raw)?)?;
    let host = host(&cfg.origin).ok_or("origin")?.to_owned();
    let app = App::new(cfg.origin, host);
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:8788").await?;
        serve(listener, app).await
    })?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;
    fn app() -> App { App::new("https://example.test".into(), "example.test".into()) }
    #[tokio::test]
    async fn boundary_refusals() {
        for (method, host, origin, body, status) in [
            ("GET", "evil.test", "https://example.test", 0, 403),
            ("POST", "example.test", "https://evil.test", 0, 403),
            ("POST", "example.test", "https://example.test", 8193, 413),
        ] {
            let req = axum::http::Request::builder().method(method).uri("/assertion").header("host",host).header("origin",origin)
                .body(axum::body::Body::from(vec![b'x';body])).unwrap();
            let r = router(app()).oneshot(req).await.unwrap(); assert_eq!(r.status().as_u16(), status);
            assert_eq!(r.headers()["cache-control"], "no-store"); assert_eq!(r.headers()["content-security-policy"], CSP);
        }
        assert!(outcome(b"Activate: active_unverified; readback verified\n").is_some());
        for reply in [&b"manifest_replayed\n"[..], b"apply_result_unknown\n", b"", b"Activate: active_unverified; readback verified"] { assert!(outcome(reply).is_none()); }
        assert!(refused(b"manifest_replayed\n"));
        for reply in [&b"apply_result_unknown\n"[..], b"admission_result_unknown\n", b"", b"Activate: partial\n"] { assert!(!refused(reply)); }
        assert!(host("https://example.test:8443").is_none());
        assert!(host("https://example.test/").is_none());
    }
    /// Wave 19H: a request the HTTP engine cannot read is refused with this page's own headers, as
    /// every other answer is, and none of the console's.
    #[tokio::test]
    async fn a_request_that_cannot_be_read_is_refused_with_this_pages_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener, app()));
        for (request, status) in [
            ("G@T / HTTP/1.1\r\n\r\n".to_owned(), 400),
            (format!("GET / HTTP/1.1\r\n{}\r\n", "x: y\r\n".repeat(200)), 431),
            // The router's own, for comparison.
            ("GET / HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n".to_owned(), 403),
        ] {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{answer}");
            for (name, value) in SECURITY_HEADERS {
                assert_eq!(answer.matches(&format!("\r\n{name}: ")).count(), 1, "{name}: {answer}");
                assert!(answer.contains(&format!("\r\n{name}: {value}\r\n")), "{name}: {answer}");
            }
            assert!(answer.contains("referrer-policy: no-referrer") && answer.contains("form-action 'none'"));
            assert!(!answer.contains("x-frame-options"), "the console's header: {answer}");
        }
        server.abort();
    }
    #[test]
    fn no_html_interpolation_or_browser_digest_input() {
        let js = include_str!("ceremony.js");
        assert!(!js.contains("innerHTML")); assert!(js.contains("textContent"));
        let p = serde_json::json!({"manifest":{"target_id":"<script>alert(1)</script>"},"digest":"node-digest","credentials":[{"id":"primary","credential_id":"AQ"}]});
        let body = br#"{"credential_id":"AQ","signature":"sig","authenticator_data":"data","client_data_json":"client"}"#;
        let raw = submission(&p,body).unwrap(); let v:serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["approval"]["manifest_digest"], "node-digest"); assert_eq!(v["manifest"],p["manifest"]);
        assert!(submission(&p,br#"{"credential_id":"AQ","credential_id":"AQ"}"#).is_none());
    }

    fn assertion_request() -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder().method("POST").uri("/assertion").header("host", "example.test").header("origin", "https://example.test")
            .body(axum::body::Body::from(&br#"{"credential_id":"AQ","signature":"sig","authenticator_data":"data","client_data_json":"client"}"#[..])).unwrap()
    }
    /// Review F6: one assertion at a time. While one waits on the node, a second is refused at
    /// once and never reaches the node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_one_assertion_at_a_time_and_a_second_is_refused_at_once() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let pending = dir.path().join("pending.json");
        std::fs::write(&pending, br#"{"origin":"https://example.test","manifest":{"target_id":"t"},"digest":"d","credentials":[{"id":"primary","credential_id":"AQ"}]}"#).unwrap();
        std::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o600)).unwrap();
        let socket = dir.path().join("submit.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reached = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = reached.clone();
        // The node: takes each connection and never answers.
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(s);
            }
        });
        let app = App { pending: Arc::new(pending), socket: Arc::new(socket), ..app() };
        let r = router(app);
        let first = tokio::spawn(r.clone().oneshot(assertion_request()));
        for _ in 0..50 {
            if reached.load(std::sync::atomic::Ordering::SeqCst) == 1 { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(reached.load(std::sync::atomic::Ordering::SeqCst), 1, "the first assertion reached the node");
        let started = Instant::now();
        let second = tokio::time::timeout(Duration::from_secs(2), r.clone().oneshot(assertion_request())).await.expect("the second waited").unwrap();
        assert_eq!(second.status().as_u16(), 429);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(reached.load(std::sync::atomic::Ordering::SeqCst), 1, "the second reached the node");
        first.abort();
    }
    /// Wave 18D: the applier's error after it changed the firewall must never read as a refusal
    /// that changed nothing.
    #[tokio::test]
    async fn an_error_after_the_change_is_never_shown_as_nothing_changed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let pending = dir.path().join("pending.json");
        std::fs::write(&pending, br#"{"origin":"https://example.test","manifest":{"target_id":"t"},"digest":"d","credentials":[{"id":"primary","credential_id":"AQ"}]}"#).unwrap();
        std::fs::set_permissions(&pending, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cases = [
            // After the change was sent, or not known to be before it.
            ("activation_unverified\n", UNKNOWN), ("release_unverified\n", UNKNOWN), ("dispatch_write_uncertain\n", UNKNOWN),
            ("nft_commit_uncertain\n", UNKNOWN), ("nft_remove_uncertain\n", UNKNOWN), ("caps_write_uncertain\n", UNKNOWN),
            ("process_timeout\n", UNKNOWN), ("apply_result_unknown\n", UNKNOWN), ("a_code_of_a_later_build\n", UNKNOWN),
            // Cut off before the end of its line.
            ("apply_result", UNKNOWN), ("manifest_replayed", UNKNOWN),
            // Checks before any change.
            ("manifest_replayed\n", "The node refused this request. Nothing was changed by it."),
            ("passkey_invalid\n", "The node refused this request. Nothing was changed by it."),
        ];
        for (n, (reply, shown)) in cases.into_iter().enumerate() {
            let socket = dir.path().join(format!("submit-{n}.sock"));
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let node = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                s.read_to_end(&mut Vec::new()).await.unwrap();
                s.write_all(reply.as_bytes()).await.unwrap();
            });
            let app = App { pending: Arc::new(pending.clone()), socket: Arc::new(socket), ..app() };
            let response = router(app).oneshot(assertion_request()).await.unwrap();
            node.await.unwrap();
            assert_eq!(response.status().as_u16(), 503, "{reply:?}");
            let body = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            assert_eq!(std::str::from_utf8(&body).unwrap(), shown, "{reply:?}");
        }
    }
}
