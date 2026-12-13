//! Bounded, validating loader for a shadow output directory. Read-only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use serde_json::Value as Json;
use spud_proto::digest::{digest_value, event_id_for, sha256_hex};
use spud_proto::strict::{self, Limits};
use spud_proto::Value;
use spud_store::fs::{ModeRule, check_private_dir, read_private_file_bounded};
use spud_store::{DbPath, OpenOptions, StoreError};

use super::{CaseRecord, ReplayEvent, RunFacts, ShadowError, Snapshot};
use crate::cases::{NOTIFICATION_STATES, SEVERITIES, STATES};
use crate::jsonview::strict_parse;
use crate::validate::{is_event_id, is_sha256_hex};

/// Most stored cases read (the offline manager's own listing cap).
pub const MAX_CASES: usize = 1000;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PROFILES: usize = 256;
const MAX_RULES_PER_EVENT: usize = 64;
const MAX_BODY_BYTES: usize = 65_536;
const MAX_RESULT_BYTES: usize = 48_000;
/// Marker written by the offline manager into its state directory.
const MARKER: &[u8] = b"spudguard.offline-manager.v1\nno-live-transports\n";
const REPORT_SCHEMA: &str = "spudguard.shadow.v1";
const STATE_DIR: &str = "offline-manager-shadow";

const UNSAFE: ShadowError = ShadowError::new("shadow_dir_unsafe");
const MISSING: ShadowError = ShadowError::new("shadow_file_missing");
const FORMAT: ShadowError = ShadowError::new("shadow_format");
const BOUND: ShadowError = ShadowError::new("shadow_bound");
const INTEGRITY: ShadowError = ShadowError::new("shadow_integrity");
const STORE: ShadowError = ShadowError::new("shadow_store_unavailable");

pub(super) fn load(root: &Path) -> Result<Snapshot, ShadowError> {
    // Absolute, already canonical: no symlinked or `..` path reaches the readers.
    if !root.is_absolute() || std::fs::canonicalize(root).ok().as_deref() != Some(root) {
        return Err(UNSAFE);
    }
    check_private_dir(root).map_err(|_| UNSAFE)?;
    let state_dir = root.join(STATE_DIR);
    check_private_dir(&state_dir).map_err(|_| UNSAFE)?;
    let marker = read_private_file_bounded(&state_dir.join("OFFLINE-ONLY"), 128, ModeRule::ExactlyOwnerRw)
        .map_err(file_error)?;
    if marker != MARKER {
        return Err(UNSAFE);
    }

    let run = run_facts(&read_json(root, "report.json")?)?;
    let evidence = evidence_by_digest(&read_json(root, "evidence.json")?)?;
    let profiles = profile_digests(&read_json(root, "model-profiles.json")?)?;
    let (cases, notification_counts) = read_store(&state_dir.join("offline-queue.sqlite"))?;
    Ok(Snapshot { root: root.to_owned(), run, cases, evidence, notification_counts, profiles })
}

fn file_error(error: StoreError) -> ShadowError {
    match error {
        StoreError::Missing => MISSING,
        StoreError::TooLarge => BOUND,
        _ => UNSAFE,
    }
}

fn read_json(root: &Path, name: &str) -> Result<Json, ShadowError> {
    let bytes = read_private_file_bounded(&root.join(name), MAX_FILE_BYTES, ModeRule::OwnerOnly).map_err(file_error)?;
    strict_parse(&bytes, MAX_FILE_BYTES as usize).ok_or(FORMAT)
}

fn run_facts(doc: &Json) -> Result<RunFacts, ShadowError> {
    let root = doc.as_object().ok_or(FORMAT)?;
    if root.get("schema").and_then(Json::as_str) != Some(REPORT_SCHEMA) {
        return Err(FORMAT);
    }
    // A shadow run never executes anything. A report that says otherwise is not one.
    if root.get("execution").and_then(Json::as_str) != Some("none") {
        return Err(INTEGRITY);
    }
    let count = |key: &str| root.get(key).and_then(Json::as_u64).ok_or(FORMAT);
    let list = |key: &str| root.get(key).and_then(Json::as_array).ok_or(FORMAT);
    let events = list("events")?;
    if events.len() > MAX_CASES {
        return Err(BOUND);
    }
    let mut replay = Vec::with_capacity(events.len());
    for event in events {
        let digest = event.get("source_digest").and_then(Json::as_str).filter(|d| is_sha256_hex(d)).ok_or(FORMAT)?;
        let rules = event.get("rule_ids").and_then(Json::as_array).ok_or(FORMAT)?;
        if rules.len() > MAX_RULES_PER_EVENT {
            return Err(BOUND);
        }
        let rule_ids = rules
            .iter()
            .map(|r| r.as_str().filter(|s| crate::validate::is_code(s)).map(str::to_owned).ok_or(FORMAT))
            .collect::<Result<Vec<_>, _>>()?;
        let rule_severity = match event.get("rule_severity") {
            None | Some(Json::Null) => None,
            Some(Json::String(s)) => Some(SEVERITIES.iter().find(|x| **x == s).ok_or(FORMAT)?.to_string()),
            Some(_) => return Err(FORMAT),
        };
        replay.push(ReplayEvent { source_digest: digest.to_owned(), rule_ids, rule_severity });
    }
    Ok(RunFacts {
        events: events.len(),
        reviewed: count("reviewed")?,
        incomplete: count("incomplete")?,
        coverage_gaps: count("coverage_gaps")?,
        parity_checked: root.get("parity_checked").and_then(Json::as_bool).ok_or(FORMAT)?,
        differences: list("differences")?.len(),
        rejected_lines: list("rejected_lines")?.len(),
        model_transport_fake_only: root.get("model_transport").and_then(Json::as_str) == Some("fake_only"),
        replay,
    })
}

/// `evidence.json` items keyed by `source_digest`. The item's own `event.event_id` is NOT the
/// stored case ID: the case body gains replay fields before it is hashed.
fn evidence_by_digest(doc: &Json) -> Result<BTreeMap<String, Json>, ShadowError> {
    let items = doc.as_array().ok_or(FORMAT)?;
    if items.len() > MAX_CASES {
        return Err(BOUND);
    }
    let mut out = BTreeMap::new();
    for item in items {
        if !item.is_object() {
            return Err(FORMAT);
        }
        if let Some(digest) = item.get("source_digest").and_then(Json::as_str)
            && is_sha256_hex(digest)
        {
            out.entry(digest.to_owned()).or_insert_with(|| item.clone());
        }
    }
    Ok(out)
}

fn profile_digests(doc: &Json) -> Result<Vec<String>, ShadowError> {
    let items = doc.as_array().ok_or(FORMAT)?;
    if items.len() > MAX_PROFILES {
        return Err(BOUND);
    }
    items.iter().map(|d| d.as_str().filter(|s| is_sha256_hex(s)).map(str::to_owned).ok_or(FORMAT)).collect()
}

fn read_store(path: &Path) -> Result<(Vec<CaseRecord>, [u64; 5]), ShadowError> {
    let db_path = DbPath::new(path).map_err(|_| UNSAFE)?;
    // Zero busy timeout: contention refuses at once instead of waiting.
    let opts = OpenOptions { busy_timeout: Duration::ZERO, cache_size_kib: Some(512), ..OpenOptions::read_only() };
    let db = spud_store::open_ro(&db_path, &opts).map_err(|e| if matches!(e, StoreError::Missing) { MISSING } else { STORE })?;
    db.execute_batch("BEGIN").map_err(|_| STORE)?;
    let result = (|| {
        let mut cases = read_cases(&db)?;
        let counts = read_notifications(&db, &mut cases)?;
        Ok((cases, counts))
    })();
    let rollback = db.execute_batch("ROLLBACK").map_err(|_| STORE);
    drop(db);
    rollback?;
    result
}

type Row = (Option<String>, Option<String>, Option<String>, Option<String>, Option<i64>, f64, f64, Option<String>, Option<i64>);

fn read_cases(db: &rusqlite::Connection) -> Result<Vec<CaseRecord>, ShadowError> {
    let mut statement = db
        .prepare(
            "SELECT CASE WHEN length(CAST(id AS BLOB))<=128 THEN id END,
                    CASE WHEN length(CAST(body_digest AS BLOB))=64 THEN body_digest END,
                    CASE WHEN length(CAST(body AS BLOB))<=65536 THEN body END,
                    CASE WHEN length(CAST(result AS BLOB))<=48000 THEN result END,
                    length(CAST(result AS BLOB)), created, updated,
                    CASE WHEN typeof(state)='text' AND length(CAST(state AS BLOB))<=16 THEN state END,
                    CASE WHEN typeof(attempts)='integer' THEN attempts END
             FROM events ORDER BY id LIMIT 1001",
        )
        .map_err(|_| STORE)?;
    let mut rows = statement.query([]).map_err(|_| STORE)?;
    let mut out: Vec<CaseRecord> = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(row) = rows.next().map_err(|_| STORE)? {
        if out.len() == MAX_CASES {
            return Err(BOUND);
        }
        let fields: Row = (
            row.get(0).map_err(|_| FORMAT)?,
            row.get(1).map_err(|_| FORMAT)?,
            row.get(2).map_err(|_| FORMAT)?,
            row.get(3).map_err(|_| FORMAT)?,
            row.get(4).map_err(|_| FORMAT)?,
            row.get(5).map_err(|_| FORMAT)?,
            row.get(6).map_err(|_| FORMAT)?,
            row.get(7).map_err(|_| FORMAT)?,
            row.get(8).map_err(|_| FORMAT)?,
        );
        let record = case_record(fields)?;
        if !seen.insert(record.id.clone()) {
            return Err(INTEGRITY);
        }
        out.push(record);
    }
    Ok(out)
}

fn case_record(row: Row) -> Result<CaseRecord, ShadowError> {
    let (id, body_digest, body, raw_result, result_len, created, updated, state, attempts) = row;
    let id = id.filter(|i| is_event_id(i)).ok_or(FORMAT)?;
    let body_digest = body_digest.filter(|d| is_sha256_hex(d)).ok_or(INTEGRITY)?;
    let body = body.filter(|b| b.len() <= MAX_BODY_BYTES).ok_or(BOUND)?;
    if result_len.is_some_and(|n| n > MAX_RESULT_BYTES as i64) {
        return Err(BOUND);
    }
    if !(created.is_finite() && created >= 0.0 && updated.is_finite() && updated >= 0.0) {
        return Err(FORMAT);
    }
    let state = state.and_then(|s| STATES.iter().copied().find(|x| *x == s)).ok_or(FORMAT)?;
    let attempts = attempts.filter(|n| (0..=3).contains(n)).ok_or(FORMAT)? as u64;

    // The stored body must be the one the digest and the event ID name.
    let parsed = strict::parse(body.as_bytes(), &Limits::EVENT).map_err(|_| FORMAT)?;
    let object = parsed.as_object().ok_or(FORMAT)?;
    if object.get("event_id").and_then(Value::as_str) != Some(id.as_str())
        || digest_value(&parsed).as_str() != body_digest
    {
        return Err(INTEGRITY);
    }
    let mut without_id = object.clone();
    without_id.remove("event_id");
    if event_id_for(&without_id).as_str() != id {
        return Err(INTEGRITY);
    }
    let severity = object
        .get("detector_severity")
        .and_then(Value::as_str)
        .and_then(|s| SEVERITIES.iter().copied().find(|x| *x == s))
        .ok_or(FORMAT)?;
    let event = match Json::try_from(parsed.clone()).map_err(|_| FORMAT)? {
        Json::Object(map) => map,
        _ => return Err(FORMAT),
    };

    let (result, result_bytes_sha256, result_canonical_digest) = match raw_result {
        None => (None, None, None),
        Some(text) => {
            let value = strict::parse(text.as_bytes(), &Limits::EVENT).map_err(|_| FORMAT)?;
            // Same rule as the report: a stored result that claims execution is not trusted.
            let obj = value.as_object().ok_or(FORMAT)?;
            if obj.get("execution").and_then(Value::as_str).is_some_and(|e| e != "none") {
                return Err(INTEGRITY);
            }
            let canonical = digest_value(&value).as_str().to_owned();
            let json = Json::try_from(value).map_err(|_| FORMAT)?;
            (Some(json), Some(sha256_hex(text.as_bytes()).as_str().to_owned()), Some(canonical))
        }
    };
    Ok(CaseRecord {
        id,
        event,
        body_digest,
        body_bytes_sha256: sha256_hex(body.as_bytes()).as_str().to_owned(),
        state,
        attempts,
        created,
        updated,
        severity,
        result,
        result_bytes_sha256,
        result_canonical_digest,
        notification: None,
    })
}

fn read_notifications(db: &rusqlite::Connection, cases: &mut [CaseRecord]) -> Result<[u64; 5], ShadowError> {
    let mut statement = db
        .prepare(
            "SELECT CASE WHEN length(CAST(event_id AS BLOB))<=128 THEN event_id END,
                    CASE WHEN length(CAST(state AS BLOB))<=16 THEN state END, created
             FROM notifications ORDER BY event_id LIMIT 1001",
        )
        .map_err(|_| STORE)?;
    let mut rows = statement.query([]).map_err(|_| STORE)?;
    let mut counts = [0_u64; 5];
    let mut seen = 0_usize;
    while let Some(row) = rows.next().map_err(|_| STORE)? {
        seen += 1;
        if seen > MAX_CASES {
            return Err(BOUND);
        }
        let id: Option<String> = row.get(0).map_err(|_| FORMAT)?;
        let state: Option<String> = row.get(1).map_err(|_| FORMAT)?;
        let created: f64 = row.get(2).map_err(|_| FORMAT)?;
        let id = id.filter(|i| is_event_id(i)).ok_or(FORMAT)?;
        let slot = state.as_deref().and_then(|s| NOTIFICATION_STATES.iter().position(|x| *x == s)).ok_or(FORMAT)?;
        let case = cases.iter_mut().find(|c| c.id == id).ok_or(INTEGRITY)?;
        if case.notification.is_some() || !created.is_finite() {
            return Err(INTEGRITY);
        }
        case.notification = Some((NOTIFICATION_STATES.get(slot).copied().unwrap_or("pending").to_owned(), created));
        if let Some(count) = counts.get_mut(slot) {
            *count += 1;
        }
    }
    Ok(counts)
}
