//! PROPOSED SOURCE ONLY: two minimum fixtures, UNCOMPILED and NEVER EXECUTED.
//! No DB/files/sockets/real credentials. Not SQLite/raw-FD lifetime research.
use super::*;
use crate::cases::{CaseError, CaseQuery, CaseStore, SourceCase};
use futures::FutureExt;
use serde_json::{Value as Json, json};
use std::{
    cell::RefCell,
    future::Future,
    panic::AssertUnwindSafe,
    sync::{Condvar, Mutex, MutexGuard, atomic::{AtomicUsize, Ordering}},
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::JoinHandle};
use tower::ServiceExt;

// Scoped to the constructing task; never a process-global budget or router.
// Constructor copies the SAME App semaphore here only under cfg(test).
tokio::task_local! {
    pub(super) static READ_JOBS: RefCell<Option<Arc<Semaphore>>>;
}
const WAIT: Duration = Duration::from_secs(2);
const GATE_CEILING: Duration = Duration::from_secs(20);
const HOST: &str = "127.0.0.1:8080";
const SENTINEL: &str = "DO_NOT_RENDER_MODEL_RESULT_SOURCE_SENTINEL";
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}
fn event(digit: char) -> String { format!("evt-{}", digit.to_string().repeat(64)) }
fn token() -> String { "x".repeat(43) } // Deliberately synthetic, never a real credential.

// Current offline-active composition input, WITHOUT the three Api.case fields
// mode/source/generated_at (the real Api supplies those). No fake spudd edge.
// Includes opaque fields that must never be mined/serialized by the new page.
fn offline_detail(id: &str) -> Json {
    json!({
        "event": {"event_id":id, "test_event":true, "detector_severity":"high",
            "observed_at":1700000002, "source":SENTINEL, "message":SENTINEL},
        "state":"needs_review", "attempts":1,
        "execution":"none", "operator_review_required":true,
        "offline_only":true, "test_only":true, "evidence_read_only":true,
        "record_digests":{"body_digest":"a".repeat(64), "body_digest_verified":true,
            "result_digest_authenticated":false},
        "provenance_limitations":{
            "schema":"spudguard.offline-console-provenance.v1",
            "source":"explicit_offline_manager", "offline_only":true, "test_only":true,
            "device_authenticated":false, "live_collection_verified":false,
            "real_inference_verified":false, "real_publication_verified":false,
            "phone_delivery_verified":false, "health":"unknown", "source_coverage":"unqualified",
            "execution":"none"
        },
        // Real producer context keys; deliberately backward but valid times.
        // Relationship is opaque adversarial text and must remain unrendered.
        "model":SENTINEL, "context":{"created":1700000001.5, "updated":1700000000.0,
            "archive":false, "execution":"none", "relationship":SENTINEL},
        "result":{"proposal_decisions":SENTINEL}, "offline_review":{"status":SENTINEL}
    })
}
struct SpyState {
    configured: bool,
    configured_calls: Vec<Source>,
    reads: Vec<(Source, String)>,
    other_calls: usize,
    reply: std::result::Result<Json, CaseError>,
}
struct MemoryCases {
    state: Mutex<SpyState>,
    gates: Option<Arc<WorkerGates>>,
}
impl MemoryCases {
    fn new() -> Self {
        Self { state: Mutex::new(SpyState {
            configured:true, configured_calls:vec![], reads:vec![], other_calls:0,
            reply:Ok(offline_detail(&event('a'))),
        }), gates:None }
    }
    fn reset(&self, configured: bool, reply: std::result::Result<Json, CaseError>) {
        let mut state = lock(&self.state);
        state.configured = configured;
        state.reply = reply;
        state.configured_calls.clear();
        state.reads.clear();
        state.other_calls = 0;
    }
    fn no_access(&self) {
        let state = lock(&self.state);
        assert!(state.configured_calls.is_empty());
        assert!(state.reads.is_empty());
        assert_eq!(state.other_calls, 0);
    }
    fn one_active_read(&self, id: &str) {
        let state = lock(&self.state);
        assert_eq!(state.configured_calls, vec![Source::Active]);
        assert_eq!(state.reads, vec![(Source::Active, id.to_owned())]);
        assert_eq!(state.other_calls, 0);
    }
}
impl CaseStore for MemoryCases {
    fn configured(&self, source: Source) -> bool {
        let mut state = lock(&self.state);
        state.configured_calls.push(source);
        state.configured
    }
    fn queue_live(&self, _: f64, _: Instant) -> Json {
        lock(&self.state).other_calls += 1;
        json!({"status":"unavailable", "reason":"not_configured"})
    }
    fn cases(&self, _: &CaseQuery, _: Instant) -> std::result::Result<Json, CaseError> {
        lock(&self.state).other_calls += 1;
        Err(CaseError::Unavailable)
    }
    fn facets(&self, _: Source, _: f64, _: Instant) -> std::result::Result<Json, CaseError> {
        lock(&self.state).other_calls += 1;
        Err(CaseError::Unavailable)
    }
    fn source_case(&self, _: Source, _: &str) -> std::result::Result<SourceCase, CaseError> {
        lock(&self.state).other_calls += 1;
        Err(CaseError::Unavailable)
    }
    fn case(&self, source: Source, id: &str, _: Instant) -> std::result::Result<Json, CaseError> {
        let (ordinal, reply) = {
            let mut state = lock(&self.state);
            let ordinal = state.reads.len();
            state.reads.push((source, id.to_owned()));
            (ordinal, state.reply.clone())
        };
        if let Some(gates) = &self.gates {
            let active = gates.active.fetch_add(1, Ordering::SeqCst) + 1;
            gates.peak.fetch_max(active, Ordering::SeqCst);
            let _exit = ReadExit(gates.clone());
            if gates.entries.send(ordinal).is_err() { return Err(CaseError::Unavailable); }
            if ordinal < 2 {
                // Finite safety ceiling even if the async fixture panics before
                // cleanup. Normal control uses release/acks, never elapsed sleep.
                let flags = lock(&gates.released);
                let (flags, _) = gates.changed.wait_timeout_while(flags, GATE_CEILING, |f| !f[ordinal])
                    .unwrap_or_else(|poison| poison.into_inner());
                if !flags[ordinal] { return Err(CaseError::Unavailable); }
            }
            return reply;
        }
        reply
    }
}
fn memory_api(cases: Arc<MemoryCases>) -> Api {
    Api { config:Arc::new(Default::default()), cases,
        telemetry:Arc::new(crate::telemetry::NoFeeds), clock:Arc::new(|| 1000.0) }
}
fn request(method: &str, uri: &str, host: &str, auth: Option<&str>) -> Request {
    let mut req = axum::http::Request::builder().method(method).uri(uri).header("host", host);
    if let Some(auth) = auth { req = req.header("authorization", format!("Bearer {auth}")); }
    req.body(axum::body::Body::empty()).unwrap()
}
async fn bounded<T>(future: impl Future<Output=T>) -> T {
    tokio::time::timeout(WAIT, future).await.expect("bounded fixture synchronization")
}
async fn exchange(app: &Router, method: &str, uri: &str, host: &str, auth: Option<&str>)
    -> (u16, axum::http::HeaderMap, String)
{
    let response = bounded(app.clone().oneshot(request(method, uri, host, auth))).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = bounded(axum::body::to_bytes(response.into_body(), MAX_OFFLINE_CASE_PAGE_BYTES + 1)).await.unwrap();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}
fn security(headers: &axum::http::HeaderMap) {
    for (key, value) in [("content-security-policy", CSP), ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"), ("x-frame-options", "DENY")]
    { assert_eq!(headers.get(key).unwrap(), value); }
}
fn fixed_refusal(status: u16, body: &str, expected_status: u16, code: &str) {
    assert_eq!(status, expected_status);
    assert_eq!(body, code);
    assert!(!body.contains('<'));
    assert!(!body.contains(SENTINEL));
}

/// Proposed minimum fixture 1: real framework dispatch/guards/HEAD, memory only.
/// Reuses canonical composition/core/renderer; no duplicate payload test suite.
#[tokio::test]
async fn offline_case_page_opt_in_selection_guards_and_head() {
    let store = Arc::new(MemoryCases::new());
    let bind = HOST.parse().unwrap();
    let auth = token();
    let a = event('a');
    let b = event('b');
    let uri = format!("/cases/{a}");
    let good = || Ok(offline_detail(&a));
    assert_eq!(CasePageMode::default(), CasePageMode::Disabled);
    // Both public entrypoints retain the same config admission.
    assert!(router(memory_api(store.clone()), auth.clone(), "0.0.0.0:8080".parse().unwrap()).is_err());
    assert!(router_with_case_pages(memory_api(store.clone()), auth.clone(),
        "0.0.0.0:8080".parse().unwrap(), CasePageMode::OfflineSnapshot).is_err());
    assert!(router_with_case_pages(memory_api(store.clone()), "short".into(), bind,
        CasePageMode::OfflineSnapshot).is_err());
    store.no_access();
    let old = router(memory_api(store.clone()), auth.clone(), bind).unwrap();
    let disabled = router_with_case_pages(memory_api(store.clone()), auth.clone(), bind, CasePageMode::Disabled).unwrap();
    for app in [&old, &disabled] {
        let (status, headers, body) = exchange(app, "GET", &uri, HOST, Some(&auth)).await;
        fixed_refusal(status, &body, 404, "not_found"); security(&headers); store.no_access();
    }
    for app in [&old, &disabled] {
        let (status, headers, body) = exchange(app, "GET", &format!("{uri}?source=archive"), HOST, Some(&auth)).await;
        fixed_refusal(status, &body, 404, "not_found"); security(&headers); store.no_access();
    }
    // A legacy API control is still handled identically. Config has no paths;
    // its absent-file branches do no filesystem I/O. Only this memory spy is read.
    let control = exchange(&old, "GET", "/api/v1/overview", HOST, Some(&auth)).await;
    let explicit = exchange(&disabled, "GET", "/api/v1/overview", HOST, Some(&auth)).await;
    assert_eq!(control.0, 200); assert_eq!(explicit.0, 200);
    assert_eq!(control.2, explicit.2); security(&control.1); security(&explicit.1);
    assert_eq!(serde_json::from_str::<Json>(&control.2).unwrap()["mode"], "snapshot");
    store.reset(true, good());
    let app = router_with_case_pages(memory_api(store.clone()), auth.clone(), bind, CasePageMode::OfflineSnapshot).unwrap();
    for (method, host, credential, expected) in [
        ("GET", HOST, None, 401), ("GET", HOST, Some("wrong"), 401),
        ("GET", "evil.example", Some(auth.as_str()), 400),
        ("POST", HOST, Some(auth.as_str()), 403),
    ] {
        let (status, headers, _) = exchange(&app, method, &uri, host, credential).await;
        assert_eq!(status, expected); security(&headers); store.no_access();
    }
    let invalid = vec!["/cases".into(), "/cases/".into(), "/cases/evt-a".into(),
        format!("/cases/evt-{}", "a".repeat(65)), format!("/cases/evt-{}", "A".repeat(64)),
        format!("/cases/%65vt-{}", "a".repeat(64)),
        "/cases/00000000-0000-4000-8000-000000000000".into(), "/cases/group-example".into(),
        format!("{uri}/"), format!("{uri}/extra")];
    for bad in invalid {
        let (status, headers, body) = exchange(&app, "GET", &bad, HOST, Some(&auth)).await;
        fixed_refusal(status, &body, 400, "invalid_event_id"); security(&headers); store.no_access();
    }
    for query in ["?", "?source=archive", "?proposal=anything"] {
        let target = format!("{uri}{query}");
        // Explicit source assertion prevents the bare '?' fixture silently
        // becoming a query-less request during HTTP Uri construction.
        assert!(target.parse::<axum::http::Uri>().unwrap().query().is_some());
        let (status, headers, body) = exchange(&app, "GET", &target, HOST, Some(&auth)).await;
        fixed_refusal(status, &body, 400, "invalid_query"); security(&headers); store.no_access();
    }
    // Query rejection takes precedence even when the reserved selection is bad.
    let (status, headers, body) = exchange(&app, "GET", "/cases/?", HOST, Some(&auth)).await;
    fixed_refusal(status, &body, 400, "invalid_query"); security(&headers); store.no_access();
    let (status, _, body) = exchange(&app, "GET", "/cases-other", HOST, Some(&auth)).await;
    fixed_refusal(status, &body, 404, "not_found"); store.no_access();
    let (status, get_headers, body) = exchange(&app, "GET", &uri, HOST, Some(&auth)).await;
    assert_eq!(status, 200); security(&get_headers); store.one_active_read(&a);
    assert!(get_headers.get("content-type").unwrap().to_str().unwrap().starts_with("text/html"));
    assert_eq!(get_headers.get("content-length").unwrap().to_str().unwrap(), body.len().to_string());
    for expected in [a.as_str(), "Offline case snapshot", "Private, read-only review", "Proposal unavailable",
        "No proposal supplied", "Health is unknown", "Observed results", "Recovery obligations and limits"]
    { assert!(body.contains(expected)); }
    for forbidden in [SENTINEL, "<form", "<button", "<input", "http-equiv=\"refresh\""]
    { assert!(!body.contains(forbidden)); }
    for expected in ["<code>1700000002</code>", "<code>1700000001.5</code>", "<code>1700000000.0</code>",
        "Queue updated-time field", "not a complete chronology or causal sequence"]
    { assert!(body.contains(expected)); }
    assert!(body.len() <= MAX_OFFLINE_CASE_PAGE_BYTES);
    store.reset(true, good());
    let (status, head_headers, head) = exchange(&app, "HEAD", &uri, HOST, Some(&auth)).await;
    assert_eq!(status, 200); assert!(head.is_empty()); security(&head_headers); store.one_active_read(&a);
    for key in ["content-length", "content-type"] { assert_eq!(head_headers.get(key), get_headers.get(key)); }
    store.reset(true, good());
    let (status, headers, body) = exchange(&app, "HEAD", &uri, HOST, None).await;
    assert_eq!(status, 401); assert!(body.is_empty()); security(&headers); store.no_access();

    // The requested A is the only lookup even when the store substitutes B.
    store.reset(true, Ok(offline_detail(&b)));
    let (status, headers, body) = exchange(&app, "GET", &uri, HOST, Some(&auth)).await;
    fixed_refusal(status, &body, 409, "case_decision_event_mismatch"); security(&headers); store.one_active_read(&a);
    assert!(!body.contains(&a) && !body.contains(&b));
    store.reset(true, Ok(offline_detail(&b)));
    let (status, headers, body) = exchange(&app, "HEAD", &uri, HOST, Some(&auth)).await;
    assert_eq!(status, 409); assert!(body.is_empty()); security(&headers); store.one_active_read(&a);
    assert_eq!(headers.get("content-length").unwrap().to_str().unwrap(), "case_decision_event_mismatch".len().to_string());
    let mut live = offline_detail(&a); live["execution"] = json!("live");
    store.reset(true, Ok(live));
    let (status, headers, body) = exchange(&app, "GET", &uri, HOST, Some(&auth)).await;
    fixed_refusal(status, &body, 409, "case_decision_envelope_unsupported"); security(&headers); store.one_active_read(&a);
    // Exact existing store error contract; no empty or healthy substitution.
    for (error, status, code) in [
        (CaseError::NotConfigured,503,"store_not_configured"), (CaseError::Missing,503,"store_missing"),
        (CaseError::Unavailable,503,"store_unavailable"), (CaseError::NotFound,404,"case_not_found"),
        (CaseError::Integrity,409,"integrity_check_failed"), (CaseError::SizeLimit,409,"case_size_limit"),
        (CaseError::Format,409,"case_format_rejected"),
    ] {
        store.reset(true, Err(error));
        let (actual, headers, body) = exchange(&app, "GET", &uri, HOST, Some(&auth)).await;
        fixed_refusal(actual, &body, status, code); security(&headers); store.one_active_read(&a);
    }
    store.reset(false, good());
    let (status, headers, body) = exchange(&app, "GET", &uri, HOST, Some(&auth)).await;
    fixed_refusal(status, &body, 503, "store_not_configured"); security(&headers);
    let state = lock(&store.state);
    assert_eq!(state.configured_calls, vec![Source::Active]); assert!(state.reads.is_empty());
}

struct WorkerGates {
    released: Mutex<[bool; 2]>,
    changed: Condvar,
    entries: mpsc::UnboundedSender<usize>,
    active: AtomicUsize,
    peak: AtomicUsize,
    returned: AtomicUsize,
}
impl WorkerGates {
    fn release(&self, index: usize) { lock(&self.released)[index] = true; self.changed.notify_all(); }
    fn release_all(&self) { *lock(&self.released) = [true, true]; self.changed.notify_all(); }
}
struct ReadExit(Arc<WorkerGates>);
impl Drop for ReadExit {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
        self.0.returned.fetch_add(1, Ordering::SeqCst);
    }
}
struct RequestDropped(mpsc::UnboundedSender<usize>, usize);
impl Drop for RequestDropped { fn drop(&mut self) { let _ = self.0.send(self.1); } }
struct OwnershipHarness {
    app: Router,
    store: Arc<MemoryCases>,
    gates: Arc<WorkerGates>,
    budget: Arc<Semaphore>,
    entries: mpsc::UnboundedReceiver<usize>,
    drops: mpsc::UnboundedReceiver<usize>,
    drop_tx: mpsc::UnboundedSender<usize>,
    requests: Vec<Option<JoinHandle<()>>>,
}
impl OwnershipHarness {
    async fn new() -> Self {
        let (entry_tx, entries) = mpsc::unbounded_channel();
        let (drop_tx, drops) = mpsc::unbounded_channel();
        let gates = Arc::new(WorkerGates { released:Mutex::new([false, false]), changed:Condvar::new(),
            entries:entry_tx, active:AtomicUsize::new(0), peak:AtomicUsize::new(0), returned:AtomicUsize::new(0) });
        let mut cases = MemoryCases::new(); cases.gates = Some(gates.clone());
        let store = Arc::new(cases);
        let (app, budget) = READ_JOBS.scope(RefCell::new(None), async {
            let app = router_with_case_pages(memory_api(store.clone()), token(), HOST.parse().unwrap(),
                CasePageMode::OfflineSnapshot).unwrap();
            let budget = READ_JOBS.with(|slot| slot.borrow().clone()).expect("same App budget captured");
            (app, budget)
        }).await;
        Self {app, store, gates, budget, entries, drops, drop_tx, requests:vec![]}
    }
    fn start(&mut self, uri: String) {
        let app = self.app.clone();
        let ack = RequestDropped(self.drop_tx.clone(), self.requests.len());
        self.requests.push(Some(tokio::spawn(async move {
            let _drop_ack = ack;
            let _ = app.oneshot(request("GET", &uri, HOST, Some(&token()))).await;
        })));
    }
    async fn cancel(&mut self, index: usize) {
        // Retain handle in harness on timeout/panic so cleanup still aborts and
        // awaits it. Awaited JoinError plus Drop ack confirms outer future drop.
        let handle = self.requests[index].as_mut().unwrap();
        handle.abort();
        let result = bounded(&mut *handle).await;
        self.requests[index] = None;
        assert!(result.unwrap_err().is_cancelled());
    }
    async fn cleanup(&mut self) -> Vec<&'static str> {
        self.gates.release_all(); // FIRST, on success, failure and caught panic.
        let mut errors = vec![];
        for slot in &mut self.requests {
            if let Some(handle) = slot.as_mut() {
                handle.abort();
                if tokio::time::timeout(WAIT, &mut *handle).await.is_err() {
                    errors.push("request task cleanup timeout");
                } else { *slot = None; }
            }
        }
        // A store-return ack alone is insufficient: the named owned permit
        // outlives the store and render. Acquiring ALL permits witnesses that
        // every admitted closure has exited its permit-owning scope.
        match tokio::time::timeout(WAIT, self.budget.clone().acquire_many_owned(2)).await {
            Ok(Ok(all)) => drop(all),
            _ => errors.push("blocking closure permit completion timeout"),
        }
        if self.gates.active.load(Ordering::SeqCst) != 0 { errors.push("active memory reader at cleanup"); }
        if self.budget.available_permits() != 2 { errors.push("worker permits not fully restored"); }
        errors
    }
}
impl Drop for OwnershipHarness {
    fn drop(&mut self) {
        // Backstop even for panic in setup/control/cleanup. Runtime owner below
        // drops and joins its workers after these gates are unconditionally open.
        self.gates.release_all();
        for task in self.requests.iter().flatten() { task.abort(); }
    }
}
async fn ownership_steps(h: &mut OwnershipHarness) {
    let a = event('a');
    let page_uri = format!("/cases/{a}");
    // Different existing/new branches, SAME constructor, shared Router clones.
    h.start(page_uri.clone());
    h.start(format!("/api/v1/case?source=active&id={a}"));
    let mut entered = [bounded(h.entries.recv()).await.unwrap(), bounded(h.entries.recv()).await.unwrap()];
    entered.sort(); assert_eq!(entered, [0, 1]);
    assert_eq!(h.gates.active.load(Ordering::SeqCst), 2);
    assert_eq!(h.budget.available_permits(), 0);
    h.cancel(0).await; h.cancel(1).await;
    let mut dropped = [bounded(h.drops.recv()).await.unwrap(), bounded(h.drops.recv()).await.unwrap()];
    dropped.sort(); assert_eq!(dropped, [0, 1]);
    // Middleware slots have been released, but the two worker gates stay shut.
    assert_eq!(*lock(&h.gates.released), [false, false]);
    assert_eq!(h.gates.returned.load(Ordering::SeqCst), 0);
    let (status, headers, body) = exchange(&h.app, "GET", &page_uri, HOST, Some(&token())).await;
    fixed_refusal(status, &body, 503, "console_readers_busy"); security(&headers);
    assert_eq!(lock(&h.store.state).reads.len(), 2);
    assert_eq!(lock(&h.store.state).configured_calls.len(), 2);
    assert!(matches!(h.entries.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
    assert_eq!(h.gates.active.load(Ordering::SeqCst), 2);
    assert_eq!(h.budget.available_permits(), 0);
    h.gates.release(0);
    let completed = bounded(h.budget.clone().acquire_owned()).await.unwrap();
    assert_eq!(h.gates.returned.load(Ordering::SeqCst), 1);
    assert_eq!(h.gates.active.load(Ordering::SeqCst), 1);
    assert_eq!(h.budget.available_permits(), 0);
    drop(completed); // Reuse only after ACTUAL job-owned permit completion.
    let (status, headers, body) = exchange(&h.app, "GET", &page_uri, HOST, Some(&token())).await;
    assert_eq!(status, 200); security(&headers); assert!(body.contains("Proposal unavailable"));
    assert_eq!(bounded(h.entries.recv()).await, Some(2));
    assert_eq!(lock(&h.store.state).reads,
        vec![(Source::Active,a.clone()),(Source::Active,a.clone()),(Source::Active,a)]);
    assert!(h.gates.peak.load(Ordering::SeqCst) <= 2);
    h.gates.release(1);
    let all = bounded(h.budget.clone().acquire_many_owned(2)).await.unwrap();
    assert_eq!(h.gates.active.load(Ordering::SeqCst), 0);
    assert_eq!(h.gates.returned.load(Ordering::SeqCst), 3);
    drop(all);
    assert_eq!(h.budget.available_permits(), 2);
}

/// Proposed minimum fixture 2: OCP-RA01 cancellation OWNERSHIP, not held DB/FD work.
#[test]
fn cancelled_requests_keep_worker_permits_until_job_completion() {
    // FOUR blocking threads: a cap of two must not mask broken admission.
    // Time only; no network driver, sockets, files or external work.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time()
        .max_blocking_threads(4).build().unwrap();
    let (outcome, cleanup_errors) = runtime.block_on(async {
        let mut harness = OwnershipHarness::new().await;
        let outcome = AssertUnwindSafe(ownership_steps(&mut harness)).catch_unwind().await;
        let errors = harness.cleanup().await;
        (outcome, errors)
    });
    // Explicit runtime drop JOINS its blocking pool, including jobs whose HTTP
    // JoinHandle was detached by cancellation. No shutdown_background/timeout.
    // Gates were opened before join; even unexpected unwinding uses Drop above
    // and finite gate waits. All request handles have been aborted/awaited.
    drop(runtime);
    assert!(cleanup_errors.is_empty(), "cleanup failed: {cleanup_errors:?}");
    if let Err(panic) = outcome { std::panic::resume_unwind(panic); }
}
