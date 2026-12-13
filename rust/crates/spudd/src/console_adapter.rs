//! Explicit offline-manager -> existing read-only console library boundary.
//! No listener, path discovery, write/control adapter, live feed or health claim.
//! Each call owns a fresh query-only connection and one bounded read snapshot.
//! Deadlines are cooperative (SQLite progress + Rust checkpoints), not hard real time.
use std::{collections::{BTreeMap, BTreeSet}, path::{Path, PathBuf}, sync::Arc, time::{Duration, Instant}};
use serde_json::{Value as Json, json};
use spud_cases::{cases::{self, Case}, case_query::{self, Filter, Order}, deadline::{self, Deadline}, queue::ReadOnlyQueue};
use spud_console::{api::{Api, Clock, Config, MODEL_FILTERS}, cases::{CaseError, CaseQuery, CaseStore, Source, SourceCase, STATES, SEVERITIES, FAILURE_CODES, NOTIFICATION_STATES, MAX_OFFSET}, telemetry::NoFeeds};
use spud_proto::{Value, digest::{digest_value, event_id_for, sha256_hex}};
use spud_store::{DbPath, OpenOptions, fs::{ModeRule, read_private_file_bounded}};

const MAX_CASES: usize = 1000;
const MAX_NOTICES: usize = 1000;
const CEILING: Duration = Duration::from_secs(3);
// Existing runtime marker contract; runtime::check_replay_path remains authoritative.
const MARKER: &[u8] = b"spudguard.offline-manager.v1\nno-live-transports\n";

/// Path-only Send+Sync state. No shared rusqlite Connection or unsafe synchronization.
#[derive(Clone, Debug)]
pub struct OfflineCaseStore { root: PathBuf }

fn check(d: &Deadline) -> Result<(), CaseError> { d.check().map_err(|_| CaseError::Unavailable) }
fn budget(at: Instant) -> Deadline {
    let now = Instant::now();
    Deadline::at(at.min(now.checked_add(CEILING).unwrap_or(now)))
}
fn failure(e: spud_cases::error::CasesError) -> CaseError {
    if e.is_not_found() { return CaseError::Missing; }
    match e.rejection() {
        Some("unknown_event") => CaseError::NotFound,
        Some("queue_evidence_integrity" | "archive_readback_integrity") => CaseError::Integrity,
        Some("case_size_limit" | "event_size_limit" | "result_size_limit") => CaseError::SizeLimit,
        Some(deadline::DEADLINE_CODE) => CaseError::Unavailable,
        Some(_) => CaseError::Format,
        None => CaseError::Unavailable,
    }
}
fn json_value(value: Value) -> Result<Json, CaseError> {
    Json::try_from(value).map_err(|_| CaseError::Format)
}
fn limitation() -> Json {
    json!({"schema":"spudguard.offline-console-provenance.v1", "offline_only":true,
        "test_only":true, "source":"explicit_offline_manager", "device_authenticated":false,
        "live_collection_verified":false, "real_inference_verified":false,
        "real_publication_verified":false, "phone_delivery_verified":false,
        "source_coverage":"unqualified", "health":"unknown", "execution":"none",
        "result_digest_authentication":"not_available_no_stored_result_digest",
        "unsupported":["archive_roles_and_segments", "network_context_enrichment",
            "full_python_facets_and_recent_outcome_semantics", "live_health_and_fleet_coverage"],
        "console_envelope_limitation":"Snapshot response mode does not attest live collection; legacy deployment descriptions are reference material, not observations of this offline store."})
}
fn annotate(mut value: Json) -> Result<Json, CaseError> {
    let out = value.as_object_mut().ok_or(CaseError::Format)?;
    out.insert("offline_only".into(), true.into());
    out.insert("test_only".into(), true.into());
    out.insert("evidence_read_only".into(), true.into());
    out.insert("provenance_limitations".into(), limitation());
    Ok(value)
}

impl OfflineCaseStore {
    /// Explicit startup path only. Never initializes, repairs or migrates state.
    /// Existing durable checkpoints must match this build; old state is refused.
    pub fn open(root: &Path) -> Result<Self, CaseError> {
        let store = Self { root: root.to_owned() };
        store.read(Instant::now() + CEILING, |_, _, _| Ok(()))?;
        Ok(store)
    }
    fn paths(&self, d: &Deadline) -> Result<PathBuf, CaseError> {
        check(d)?;
        crate::runtime::check_replay_path(&self.root).map_err(|_| CaseError::Unavailable)?;
        // Do not admit symlinked/aliased roots, parent traversal or deployment roots.
        if std::fs::canonicalize(&self.root).map_err(|_| CaseError::Missing)? != self.root
            || !self.root.file_name().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with("offline-manager-")) {
            return Err(CaseError::Unavailable);
        }
        spud_store::fs::check_private_dir(&self.root).map_err(|_| CaseError::Unavailable)?;
        if read_private_file_bounded(&self.root.join("OFFLINE-ONLY"), 128, ModeRule::ExactlyOwnerRw)
            .map_err(|_| CaseError::Unavailable)? != MARKER { return Err(CaseError::Unavailable); }
        // No incidental archive discovery/role adoption. Existence alone refuses this slice.
        for name in ["archive-segments", "archive.sqlite"] {
            check(d)?;
            match std::fs::symlink_metadata(self.root.join(name)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(CaseError::NotConfigured),
            }
        }
        check(d)?;
        Ok(self.root.join("offline-queue.sqlite"))
    }
    fn read<T>(&self, at: Instant, f: impl FnOnce(&ReadOnlyQueue, &[Record], &Deadline) -> Result<T, CaseError>) -> Result<T, CaseError> {
        let d = budget(at);
        let path = self.paths(&d)?;
        let path = DbPath::new(path).map_err(|_| CaseError::Unavailable)?;
        check(&d)?;
        // Zero busy timeout throughout opening/querying: contention refuses immediately.
        // Progress requires &mut Connection, so install through the public Db API BEFORE
        // transferring ownership to the public ReadOnlyQueue::from_db constructor.
        let mut db = spud_store::open_ro(&path, &OpenOptions {busy_timeout:Duration::ZERO,
            cache_size_kib:Some(512), ..OpenOptions::read_only()}).map_err(|e| {
                if matches!(e, spud_store::StoreError::Missing) { CaseError::Missing } else { CaseError::Unavailable }
            })?;
        check(&d)?;
        deadline::install_progress(&mut db, &d).map_err(failure)?;
        check(&d)?;
        db.execute_batch("BEGIN").map_err(|_| CaseError::Unavailable)?;
        let mut queue = ReadOnlyQueue::from_db(db, false);
        queue.set_deadline(Some(d.clone()));
        let result = (|| {
            check(&d)?;
            schema(&queue, &d)?;
            // Existing manager readback validates origin/checkpoint, current build,
            // evidence/wire bindings and findings. No new backup/state-format verifier.
            crate::durable::read_detection(queue.db(), 1).map_err(|_| CaseError::Integrity)?;
            check(&d)?;
            let records = scan(&queue, &d)?;
            check(&d)?;
            f(&queue, &records, &d)
        })();
        let rollback = queue.db().execute_batch("ROLLBACK").map_err(|_| CaseError::Unavailable);
        drop(queue); // no work continues after return; dedicated connection closes here
        rollback?;
        check(&d)?;
        result
    }
}

fn schema(queue: &ReadOnlyQueue, d: &Deadline) -> Result<(), CaseError> {
    for name in ["events", "notifications", "manager_replay_sources", "detection_checkpoint"] {
        check(d)?;
        let kind: String = queue.db().query_row("SELECT type FROM sqlite_schema WHERE name=?1", [name], |r| r.get(0))
            .map_err(|_| CaseError::Format)?;
        if kind != "table" { return Err(CaseError::Format); }
    }
    Ok(())
}
struct Record {
    id: String, case: Case, state: String, severity: String, reason: Option<String>, model: Option<String>,
    attempts: i64, created: f64, updated: f64, body_digest: String, body_bytes_sha256: String,
    result: Option<String>, result_bytes_sha256: Option<String>, result_canonical_digest: Option<String>,
}
impl Record {
    fn digests(&self) -> Json {
        json!({"body_digest":self.body_digest, "body_bytes_sha256":self.body_bytes_sha256,
            "body_digest_verified":true, "result_bytes_sha256":self.result_bytes_sha256,
            "result_canonical_digest":self.result_canonical_digest,
            "result_digest_authenticated":false})
    }
}
fn code(s: &str) -> bool { spud_console::validate::is_code(s) }
fn finite_nonnegative(n: f64) -> bool { n.is_finite() && n >= 0.0 }
fn id(id: &str) -> Result<(), CaseError> {
    if spud_console::validate::is_event_id(id) { Ok(()) } else { Err(CaseError::Format) }
}
fn scan(queue: &ReadOnlyQueue, d: &Deadline) -> Result<Vec<Record>, CaseError> {
    check(d)?;
    let mut stmt = queue.db().prepare("SELECT CASE WHEN length(CAST(id AS BLOB))<=128 THEN id END,
        CASE WHEN length(CAST(body_digest AS BLOB))=64 THEN body_digest END,
        CASE WHEN length(CAST(body AS BLOB))<=65536 THEN body END,
        CASE WHEN length(CAST(result AS BLOB))<=48000 THEN result END,
        length(CAST(result AS BLOB)),created,updated,
        CASE WHEN typeof(state)='text' AND length(CAST(state AS BLOB))<=16 THEN state END,
        CASE WHEN typeof(attempts)='integer' THEN attempts END FROM events ORDER BY id LIMIT 1001")
        .map_err(|_| CaseError::Unavailable)?;
    let mut rows = stmt.query([]).map_err(|_| CaseError::Unavailable)?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(row) = rows.next().map_err(|_| CaseError::Unavailable)? {
        check(d)?;
        if out.len() == MAX_CASES { return Err(CaseError::SizeLimit); }
        let event_id: String = row.get(0).map_err(|_| CaseError::Format)?;
        id(&event_id)?;
        if !seen.insert(event_id.clone()) { return Err(CaseError::Integrity); }
        let body_digest: String = row.get(1).map_err(|_| CaseError::Integrity)?;
        let body: String = row.get(2).map_err(|_| CaseError::SizeLimit)?;
        let raw_result: Option<String> = row.get(3).map_err(|_| CaseError::Format)?;
        let result_len: Option<i64> = row.get(4).map_err(|_| CaseError::Format)?;
        if result_len.is_some_and(|n| n > cases::MAX_RESULT_BYTES) { return Err(CaseError::SizeLimit); }
        let created: f64 = row.get(5).map_err(|_| CaseError::Format)?;
        let updated: f64 = row.get(6).map_err(|_| CaseError::Format)?;
        if !finite_nonnegative(created) || !finite_nonnegative(updated) { return Err(CaseError::Format); }
        let stored_state: String = row.get(7).map_err(|_| CaseError::Format)?;
        let stored_attempts: i64 = row.get(8).map_err(|_| CaseError::Format)?;
        if !STATES.contains(&stored_state.as_str()) || !(0..=3).contains(&stored_attempts) { return Err(CaseError::Format); }
        check(d)?;
        let case = cases::bounded_get(queue, &event_id).map_err(failure)?;
        let event = case.event.as_object().ok_or(CaseError::Format)?;
        if event.get("event_id").and_then(Value::as_str) != Some(event_id.as_str())
            || digest_value(&case.event).as_str() != body_digest { return Err(CaseError::Integrity); }
        let mut without_id = event.clone();
        without_id.remove("event_id");
        if event_id_for(&without_id).as_str() != event_id { return Err(CaseError::Integrity); }
        // Validate the existing normalized alert schema, preserving its original
        // operator-import provenance; an offline test flag is never device identity.
        spud_ingest::intake::to_alert(event).map_err(|_| CaseError::Format)?;
        if event.get("test_event") != Some(&Value::Bool(true))
            || event.get("offline_replay").and_then(|v| v.get("schema")).and_then(Value::as_str) != Some(crate::VERSION)
            || event.get("offline_replay").and_then(|v| v.get("device_authenticated")) != Some(&Value::Bool(false)) {
            return Err(CaseError::Format);
        }
        let state = case.state.as_str().filter(|s| STATES.contains(s)).ok_or(CaseError::Format)?.to_owned();
        let attempts = case.attempts.as_number().and_then(|n| n.as_i64()).filter(|n| (0..=3).contains(n)).ok_or(CaseError::Format)?;
        let severity = event.get("detector_severity").and_then(Value::as_str).filter(|s| SEVERITIES.contains(s))
            .ok_or(CaseError::Format)?.to_owned();
        let mut reason = None;
        let mut model = None;
        if let Some(result) = &case.result {
            let result = result.as_object().ok_or(CaseError::Format)?;
            if result.get("manager_version").and_then(Value::as_str) != Some(crate::VERSION)
                || result.get("execution").and_then(Value::as_str) != Some("none")
                || result.get("real_inference_verified") != Some(&Value::Bool(false))
                || result.get("source_event_sha256").and_then(Value::as_str) != Some(body_digest.as_str()) {
                return Err(CaseError::Integrity);
            }
            reason = result.get("reason").map(|v| v.as_str().filter(|s| code(s)).map(str::to_owned).ok_or(CaseError::Format)).transpose()?;
            model = result.get("investigator_model").map(|v| v.as_str().filter(|s| MODEL_FILTERS.contains(s)).map(str::to_owned).ok_or(CaseError::Format)).transpose()?;
        }
        let result_canonical_digest = case.result.as_ref().map(|v| digest_value(v).to_string());
        let result_bytes_sha256 = raw_result.as_ref().map(|s| sha256_hex(s.as_bytes()).to_string());
        out.push(Record {id:event_id, case, state, severity, attempts, reason, model, created, updated,
            body_digest, body_bytes_sha256:sha256_hex(body.as_bytes()).to_string(), result:raw_result,
            result_bytes_sha256, result_canonical_digest});
        check(d)?;
    }
    Ok(out)
}

fn active(source: Source) -> Result<(), CaseError> {
    if source == Source::Active { Ok(()) } else { Err(CaseError::NotConfigured) }
}
fn order(query: &CaseQuery) -> Result<Order, CaseError> {
    active(query.source)?;
    if !(1..=100).contains(&query.limit) || query.offset > MAX_OFFSET
        || query.state.is_some_and(|s| !STATES.contains(&s))
        || query.severity.is_some_and(|s| !SEVERITIES.contains(&s))
        || query.reason.is_some_and(|s| !FAILURE_CODES.contains(&s))
        || query.model.is_some_and(|s| !MODEL_FILTERS.contains(&s)) { return Err(CaseError::Format); }
    match query.order { "newest" => Ok(Order::Newest), "oldest" => Ok(Order::Oldest), "updated" => Ok(Order::Updated), _ => Err(CaseError::Format) }
}
fn add(map: &mut BTreeMap<String, usize>, key: &str) { *map.entry(key.to_owned()).or_default() += 1; }
fn notices(queue: &ReadOnlyQueue, records: &[Record], d: &Deadline) -> Result<Json, CaseError> {
    check(d)?;
    let mut stmt = queue.db().prepare("SELECT CASE WHEN length(CAST(event_id AS BLOB))<=128 THEN event_id END,
        CASE WHEN length(CAST(state AS BLOB))<=16 THEN state END,attempts,test_event FROM notifications ORDER BY event_id LIMIT 1001").map_err(|_| CaseError::Unavailable)?;
    let mut rows = stmt.query([]).map_err(|_| CaseError::Unavailable)?;
    let mut counts: BTreeMap<String, usize> = NOTIFICATION_STATES.into_iter().map(|s| (s.into(),0)).collect();
    let mut count = 0;
    let mut seen = BTreeSet::new();
    while let Some(row) = rows.next().map_err(|_| CaseError::Unavailable)? {
        check(d)?;
        if count == MAX_NOTICES { return Err(CaseError::SizeLimit); }
        let event_id: String = row.get(0).map_err(|_| CaseError::Format)?;
        id(&event_id)?;
        if !seen.insert(event_id.clone()) { return Err(CaseError::Integrity); }
        let state: String = row.get(1).map_err(|_| CaseError::Format)?;
        let attempts: i64 = row.get(2).map_err(|_| CaseError::Format)?;
        let test: i64 = row.get(3).map_err(|_| CaseError::Format)?;
        if !NOTIFICATION_STATES.contains(&state.as_str()) || attempts < 0 || test != 1
            || !records.iter().any(|r| r.id == event_id) { return Err(CaseError::Integrity); }
        add(&mut counts, &state);
        count += 1;
    }
    Ok(json!({"status":"offline_snapshot", "counts":counts, "total":count,
        "phone_delivery_verified":false, "real_publication_verified":false}))
}

impl CaseStore for OfflineCaseStore {
    fn configured(&self, source: Source) -> bool { source == Source::Active }
    fn cases(&self, query: &CaseQuery, at: Instant) -> Result<Json, CaseError> {
        let ordering = order(query)?;
        self.read(at, |queue, records, d| {
            check(d)?;
            let filter = Filter {state:query.state.map(str::to_owned), severity:query.severity.map(str::to_owned),
                reason:query.reason.map(str::to_owned), model:query.model.map(str::to_owned)};
            let page = case_query::query_cases(queue, false, &filter, ordering, i64::from(query.limit),
                i64::try_from(query.offset).map_err(|_| CaseError::Format)?).map_err(failure)?;
            check(d)?;
            let mut page = json_value(Value::Object(page))?;
            let items = page.get_mut("cases").and_then(Json::as_array_mut).ok_or(CaseError::Format)?;
            for item in items {
                check(d)?;
                // Never turn an integrity failure into a healthy/missing record.
                if item.get("record_error").is_some() { return Err(CaseError::Integrity); }
                let key = item.get("event_id").and_then(Json::as_str).ok_or(CaseError::Format)?;
                let record = records.iter().find(|r| r.id == key).ok_or(CaseError::Integrity)?;
                let obj = item.as_object_mut().ok_or(CaseError::Format)?;
                obj.insert("record_digests".into(), record.digests());
                obj.insert("offline_only".into(), true.into());
            }
            page.as_object_mut().ok_or(CaseError::Format)?.insert("order".into(), query.order.into());
            annotate(page)
        })
    }
    fn facets(&self, source: Source, now: f64, at: Instant) -> Result<Json, CaseError> {
        active(source)?;
        if !finite_nonnegative(now) { return Err(CaseError::Format); }
        self.read(at, |_, records, d| {
            let mut states: BTreeMap<String, usize> = STATES.into_iter().map(|s| (s.into(),0)).collect();
            let mut severities: BTreeMap<String, usize> = SEVERITIES.into_iter().map(|s| (s.into(),0)).collect();
            let mut reasons = BTreeMap::new();
            let mut models = BTreeMap::new();
            let mut matrix: BTreeMap<String, BTreeMap<String, usize>> = STATES.into_iter()
                .map(|s| (s.into(),SEVERITIES.into_iter().map(|v| (v.into(),0)).collect())).collect();
            for r in records {
                check(d)?;
                add(&mut states, &r.state); add(&mut severities, &r.severity);
                add(&mut reasons, r.reason.as_deref().unwrap_or("none"));
                add(&mut models, r.model.as_deref().unwrap_or("none"));
                add(matrix.get_mut(&r.state).ok_or(CaseError::Format)?, &r.severity);
            }
            annotate(json!({"status":"offline_snapshot", "scope":"all_retained_active_cases_max1000",
                "total":records.len(), "states":states, "severities":severities, "reasons":reasons,
                "models":models, "state_severity":matrix, "degraded":false,
                "python_facets_parity":"unqualified"}))
        })
    }
    fn case(&self, source: Source, event_id: &str, at: Instant) -> Result<Json, CaseError> {
        active(source)?; id(event_id)?;
        self.read(at, |queue, records, d| {
            let r = records.iter().find(|r| r.id == event_id).ok_or(CaseError::NotFound)?;
            check(d)?;
            let detail = cases::case_detail(queue, event_id, false, None).map_err(failure)?;
            check(d)?;
            let mut detail = json_value(Value::Object(detail))?;
            let obj = detail.as_object_mut().ok_or(CaseError::Format)?;
            obj.insert("record_digests".into(), r.digests());
            // Preserve the real offline verdict as escaped JSON data; no raw prompt/source.
            obj.insert("offline_review".into(), json!({"status":r.case.result.as_ref().and_then(|v| v.get("status")).and_then(Value::as_str),
                "verdict_projection":"not_implemented", "execution":"none", "real_inference_verified":false}));
            annotate(detail)
        })
    }
    fn source_case(&self, source: Source, event_id: &str) -> Result<SourceCase, CaseError> {
        active(source)?; id(event_id)?;
        self.read(Instant::now() + CEILING, |_, records, d| {
            check(d)?;
            let r = records.iter().find(|r| r.id == event_id).ok_or(CaseError::NotFound)?;
            Ok(SourceCase {state:r.state.clone(), attempts:r.attempts, body_digest:r.body_digest.clone(), result:r.result.clone()})
        })
    }
    fn queue_live(&self, now: f64, at: Instant) -> Json {
        let result = if !finite_nonnegative(now) { Err(CaseError::Format) } else {
            self.read(at, |queue, records, d| {
                let mut states = serde_json::Map::new();
                for state in STATES {
                    check(d)?;
                    let mut count = 0;
                    let mut oldest: Option<f64> = None;
                    let mut reversed = false;
                    for r in records {
                        check(d)?;
                        if r.state != state { continue; }
                        count += 1;
                        if r.created > now { reversed = true; }
                        oldest = Some(oldest.map_or(r.created, |n| n.min(r.created)));
                    }
                    states.insert(state.into(),json!({"count":count, "oldest_age_seconds":
                        if reversed {None} else {oldest.map(|n| now-n)}, "clock_order_uncertain":reversed}));
                }
                check(d)?;
                let mut recent: Vec<_> = records.iter().collect();
                recent.sort_by(|a,b| b.updated.total_cmp(&a.updated).then(a.id.cmp(&b.id)));
                let mut outcomes = BTreeMap::new();
                for r in recent.into_iter().take(100) {
                    check(d)?;
                    let status = r.case.result.as_ref().and_then(|v| v.get("status")).and_then(Value::as_str).unwrap_or("no_result");
                    if !code(status) { return Err(CaseError::Format); }
                    add(&mut outcomes, status);
                }
                let notifications = notices(queue, records, d)?;
                annotate(json!({"status":"offline_snapshot", "live_health":"not_configured", "states":states,
                    "recent_outcomes":{"scope":"last100_retained_by_updated_not_time_window", "counts":outcomes},
                    "notifications":notifications, "total":records.len(), "clock_basis":"caller_wall_time_unqualified"}))
            })
        };
        result.unwrap_or_else(|e| json!({"status":"unavailable", "reason":e.http().reason,
            "offline_only":true, "provenance_limitations":limitation()}))
    }
}

/// Build the existing Api with real offline case reads and NoFeeds. No bind/router
/// invocation occurs. Caller must retain the existing console router protections.
/// Wider file/feed/operator configuration refuses; there is no write adapter.
/// Api envelopes describe snapshots; reference deployment descriptions are not observed coverage.
pub fn offline_api(root: &Path, config: Config, clock: Clock) -> Result<Api, CaseError> {
    if config.operator_store.is_some() || config.queue.is_some()
        || config.health.is_some() || config.unifi_health.is_some() || config.provider_status.is_some()
        || config.grafana_url.is_some() || !config.planned.is_empty() || config.evaluation.is_some() {
        return Err(CaseError::NotConfigured);
    }
    Ok(Api {config:Arc::new(config), cases:Arc::new(OfflineCaseStore::open(root)?), telemetry:Arc::new(NoFeeds), clock})
}
