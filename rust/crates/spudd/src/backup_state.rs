//! Candidate read-only current-build manager validator. Segment-free only.
//! Refusal and pure legacy publication history are validated. Mixed single/batch
//! publication histories remain unsupported pending complete cross-state qualification.
use crate::{Error, Result};
use spud_backup::{
    Budget,
    manager_snapshot::{ManagerFacts, ManagerVerifier},
};
use spud_notify::outbox::PROVIDER_ACCEPTED;
use spud_proto::{Value, strict::Limits};
use spud_store::{
    Db,
    rusqlite::{Row, types::ValueRef},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const DEADLINE: &str = "manager_snapshot_deadline";
const SCHEMA_ERROR: &str = "manager_snapshot_schema";
const ROW_ERROR: &str = "manager_snapshot_row";
// Frozen copy of our own durable.rs DDL. Actual final-overlay Manager producers
// exercise this exact contract; no received SQL is ever executed.
const DURABLE_DDL: &str = r#"CREATE TABLE manager_wire_failures(code TEXT PRIMARY KEY,count INTEGER NOT NULL);
CREATE TABLE manager_wire_origin(id INTEGER PRIMARY KEY CHECK(id=1),schema TEXT NOT NULL);
INSERT INTO manager_wire_origin VALUES(1,'spudguard.manager-wire.v1');
CREATE TABLE manager_wire_peers(device TEXT PRIMARY KEY,binding BLOB NOT NULL,detector_id TEXT NOT NULL UNIQUE);
CREATE TABLE manager_wire_records(device TEXT NOT NULL,epoch INTEGER NOT NULL,seq INTEGER NOT NULL,event_id TEXT NOT NULL,source TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(device,epoch,seq),UNIQUE(device,event_id));
CREATE TABLE manager_wire_cursors(device TEXT PRIMARY KEY,epoch INTEGER NOT NULL,seq INTEGER NOT NULL);
CREATE TABLE manager_wire_health(device TEXT PRIMARY KEY,records INTEGER NOT NULL,through_seq INTEGER NOT NULL,live_verified INTEGER NOT NULL CHECK(live_verified=0));
CREATE TABLE detection_checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, body BLOB NOT NULL, digest TEXT NOT NULL);
CREATE TABLE detection_evidence(id TEXT PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, body BLOB NOT NULL, digest TEXT NOT NULL);
CREATE TABLE detection_findings(id TEXT PRIMARY KEY, body BLOB NOT NULL, digest TEXT NOT NULL);
CREATE TABLE detection_refusals(code TEXT PRIMARY KEY, count INTEGER NOT NULL, first_digest TEXT NOT NULL, last_digest TEXT NOT NULL);
CREATE TABLE detection_failures(code TEXT PRIMARY KEY, count INTEGER NOT NULL);
CREATE TABLE detection_origin(id INTEGER PRIMARY KEY CHECK(id=1), schema TEXT NOT NULL);
INSERT INTO detection_origin VALUES(1,'spudguard.durable-offline-detection.v2');"#;
const REPLAY_DDL: &str = "CREATE TABLE manager_replay_sources(
            event_id TEXT NOT NULL,fixture_sha256 TEXT NOT NULL,collector_id TEXT NOT NULL,
            PRIMARY KEY(event_id,fixture_sha256))";
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::new(code)) }
}
fn tick(b: &Budget) -> Result<()> {
    b.check(DEADLINE).map_err(|e| Error::new(e.code()))
}
fn hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn token(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn event_id(s: &str) -> bool {
    spud_proto::types::EventId::parse(s).is_ok()
}
fn text<'a>(r: &'a Row<'_>, i: usize, max: usize) -> Result<&'a str> {
    match r.get_ref(i)? {
        ValueRef::Text(v) if v.len() <= max => std::str::from_utf8(v).map_err(|_| Error::new(ROW_ERROR)),
        _ => Err(Error::new(ROW_ERROR)),
    }
}
fn integer(r: &Row<'_>, i: usize) -> Result<i64> {
    match r.get_ref(i)? {
        ValueRef::Integer(n) if n >= 0 => Ok(n),
        _ => Err(Error::new(ROW_ERROR)),
    }
}
fn nullable(r: &Row<'_>, i: usize) -> Result<bool> {
    Ok(matches!(r.get_ref(i)?, ValueRef::Null))
}
fn time(r: &Row<'_>, i: usize) -> Result<f64> {
    let n = match r.get_ref(i)? {
        ValueRef::Integer(n) => n as f64,
        ValueRef::Real(n) => n,
        _ => return Err(Error::new(ROW_ERROR)),
    };
    require(n.is_finite() && n >= 0., ROW_ERROR)?;
    Ok(n)
}
fn optional_time(r: &Row<'_>, i: usize) -> Result<Option<f64>> {
    if nullable(r, i)? { Ok(None) } else { time(r, i).map(Some) }
}
fn json(bytes: &[u8], max: usize) -> Result<Value> {
    spud_proto::strict::parse(bytes, &Limits::with_max_bytes(max)).map_err(|e| Error::new(e.code()))
}
fn canonical(text: &str, max: usize) -> Result<Value> {
    let v = json(text.as_bytes(), max)?;
    require(spud_proto::canonical::to_vec(&v) == text.as_bytes(), ROW_ERROR)?;
    Ok(v)
}
// Exact stored DDL, including constraints, order and spelling. More restrictive
// than SQL equivalence by design. Whitespace aliases require a new qualification.
fn contracts() -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for ddl in [
        spud_core::queue::SCHEMA,
        spud_notify::schema::NOTIFICATIONS_DDL,
        spud_notify::schema::BATCHES_DDL,
        DURABLE_DDL,
        REPLAY_DDL,
    ] {
        for s in ddl.split(';').map(str::trim) {
            if !s.starts_with("CREATE ") {
                continue;
            }
            let s = s.replace("IF NOT EXISTS ", "");
            let rest = s
                .strip_prefix("CREATE TABLE ")
                .or_else(|| s.strip_prefix("CREATE INDEX "))
                .ok_or(Error::new(SCHEMA_ERROR))?;
            let name = rest.split(['(', ' ']).next().ok_or(Error::new(SCHEMA_ERROR))?;
            out.insert(name.into(), s);
        }
    }
    let n = out.get_mut("notifications").ok_or(Error::new(SCHEMA_ERROR))?;
    require(n.pop() == Some(')'), SCHEMA_ERROR)?;
    n.push_str(", test_event INTEGER NOT NULL DEFAULT 0, batch_id TEXT)");
    out.insert("sqlite_sequence".into(), "CREATE TABLE sqlite_sequence(name,seq)".into());
    Ok(out)
}
fn schema(db: &Db, b: &Budget) -> Result<(String, Vec<String>)> {
    let contracts = contracts()?;
    let mut expected = BTreeMap::new();
    for (name, sql) in &contracts {
        let table = sql.starts_with("CREATE TABLE ");
        expected.insert(
            name.clone(),
            (
                if table { "table" } else { "index" }.to_owned(),
                if table { name.clone() } else { "events".into() },
                Some(sql.clone()),
            ),
        );
        if table
            && !matches!(
                name.as_str(),
                "sqlite_sequence"
                    | "notification_attempts"
                    | "detection_checkpoint"
                    | "detection_origin"
                    | "manager_wire_origin"
            )
        {
            expected.insert(format!("sqlite_autoindex_{name}_1"), ("index".into(), name.clone(), None));
            if matches!(name.as_str(), "detection_evidence" | "manager_wire_peers" | "manager_wire_records") {
                expected.insert(format!("sqlite_autoindex_{name}_2"), ("index".into(), name.clone(), None));
            }
        }
    }
    let mut st=db.prepare("SELECT CASE WHEN length(CAST(type AS BLOB))<=8 THEN type END,CASE WHEN length(CAST(name AS BLOB))<=80 THEN name END,CASE WHEN length(CAST(tbl_name AS BLOB))<=80 THEN tbl_name END,CASE WHEN length(CAST(sql AS BLOB))<=16384 THEN sql END FROM main.sqlite_schema LIMIT 65")?;
    let mut rows = st.query([])?;
    let mut seen = BTreeSet::new();
    while let Some(r) = rows.next()? {
        tick(b)?;
        require(seen.len() < 64, SCHEMA_ERROR)?;
        let kind = text(r, 0, 8)?;
        let name = text(r, 1, 80)?;
        let owner = text(r, 2, 80)?;
        let sql = if nullable(r, 3)? { None } else { Some(text(r, 3, 16384)?.to_owned()) };
        require(expected.get(name) == Some(&(kind.into(), owner.into(), sql)), SCHEMA_ERROR)?;
        require(seen.insert(name.to_owned()), SCHEMA_ERROR)?;
    }
    require(seen.len() == expected.len(), SCHEMA_ERROR)?;
    let tables =
        contracts.iter().filter(|(_, s)| s.starts_with("CREATE TABLE ")).map(|(n, _)| n.clone()).collect::<Vec<_>>();
    for table in &tables {
        tick(b)?;
        let mut st = db.prepare(&format!("PRAGMA main.table_xinfo({table})"))?;
        let mut rows = st.query([])?;
        let mut n = 0;
        while let Some(r) = rows.next()? {
            require(n < 32 && r.get::<_, i64>(0)? == n && r.get::<_, i64>(6)? == 0, SCHEMA_ERROR)?;
            n += 1;
        }
        require(n > 0, SCHEMA_ERROR)?;
    }
    let encoded = spud_proto::canonical::to_vec_serialize(&expected).map_err(|_| Error::new(SCHEMA_ERROR))?;
    Ok((spud_proto::digest::sha256_hex(&encoded).to_string(), tables))
}
// A dedicated mutable connection permits installation of the same absolute
// Budget before any SQL. Validation itself owns a read transaction and writes
// no database rows; the progress handler remains installed on return.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSummary {
    pub facts: ManagerFacts,
    pub queue_rows: u64,
    pub notification_rows: u64,
    pub replay_rows: u64,
}
/// Standalone validation with a hard 30-second ceiling.
pub fn validate_snapshot_queue(db: &mut Db) -> Result<SnapshotSummary> {
    validate_snapshot_queue_with_budget(db, &Budget::default())
}
/// Caller supplies the same absolute budget used for capture/receive/restore.
/// Requires an autocommit connection dedicated to this validation operation.
/// Installs bounded busy/progress handlers before any statement; it never
/// writes database rows. The installed handler remains; use a dedicated connection.
pub fn validate_snapshot_queue_with_budget(db: &mut Db, budget: &Budget) -> Result<SnapshotSummary> {
    let b = budget.tightened(Duration::from_secs(30));
    tick(&b)?;
    require(db.is_autocommit(), "manager_snapshot_transaction")?;
    b.install(db).map_err(|e| Error::new(e.code()))?;
    tick(&b)?;
    let tx = db.unchecked_transaction()?;
    let mut databases = db.prepare("PRAGMA database_list")?;
    let mut names = databases.query([])?;
    let mut count = 0;
    let mut has_temp = false;
    while let Some(r) = names.next()? {
        count += 1;
        let name = text(r, 1, 4)?;
        let seq = r.get::<_, i64>(0)?;
        require(count <= 2 && ((seq == 0 && name == "main") || (seq == 1 && name == "temp")), SCHEMA_ERROR)?;
        has_temp |= name == "temp";
    }
    require(count >= 1, SCHEMA_ERROR)?;
    drop(names);
    drop(databases);
    if has_temp {
        require(
            db.query_row("SELECT count(*) FROM temp.sqlite_schema", [], |r| r.get::<_, i64>(0))? == 0,
            SCHEMA_ERROR,
        )?;
    }
    let (schema_sha256, tables) = schema(db, &b)?;
    let page: i64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let size: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    require(page > 0 && size > 0 && page.saturating_mul(size) <= 32 * 1024 * 1024, "manager_snapshot_limit")?;
    require(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? == 0
            && db.query_row("PRAGMA application_id", [], |r| r.get::<_, i64>(0))? == 0,
        SCHEMA_ERROR,
    )?;
    // Bound every table and every cell before any application materialization.
    for table in tables {
        tick(&b)?;
        let cap = match table.as_str() {
            "events" | "notifications" | "detection_evidence" | "detection_findings" | "manager_wire_records" => 1000,
            "manager_replay_sources" | "archived_events" | "notification_attempts" | "notification_batches" => 10000,
            _ => 64,
        };
        let n: i64 = db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        require(n <= cap, "manager_snapshot_limit")?;
        let mut st = db.prepare(&format!("PRAGMA table_xinfo({table})"))?;
        let columns = st
            .query_map([], |r| {
                Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(5)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (col, kind, notnull, pk) in columns {
            let type_check = match kind.as_str() {
                "TEXT" => format!("typeof({col})!='text'"),
                "BLOB" => format!("typeof({col})!='blob'"),
                "INTEGER" => format!("(typeof({col})!='integer' OR {col}<0)"),
                "REAL" => {
                    format!("(typeof({col}) NOT IN ('integer','real') OR {col}<0 OR {col}>1.7976931348623157e308)")
                }
                "" if table == "sqlite_sequence" => continue,
                _ => return Err(Error::new(SCHEMA_ERROR)),
            };
            let null_check = if notnull != 0 || pk != 0 { format!("{col} IS NULL OR ") } else { String::new() };
            let bad: bool = db.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE {null_check}({col} IS NOT NULL AND {type_check}))"),
                [],
                |r| r.get(0),
            )?;
            require(!bad, ROW_ERROR)?;
            let max = match (table.as_str(), col.as_str()) {
                ("detection_checkpoint", "body") => crate::durable::MAX_CHECKPOINT_BYTES,
                ("events", "body") => 65536,
                ("events", "result") => 48000,
                ("notification_batches", "members") => 8192,
                ("manager_wire_peers", "binding") => 8192,
                ("manager_wire_records", "body") => 16384,
                (_, "body") => 2048,
                _ => 256,
            };
            let bad: bool = db.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE length(CAST({col} AS BLOB))>{max})"),
                [],
                |r| r.get(0),
            )?;
            require(!bad, "manager_snapshot_limit")?;
        }
    }
    let mut st = db.prepare("PRAGMA integrity_check(1)")?;
    let mut rows = st.query([])?;
    require(
        rows.next()?.is_some_and(|r| r.get::<_, String>(0).ok().as_deref() == Some("ok")) && rows.next()?.is_none(),
        "manager_snapshot_integrity",
    )?;
    drop(rows);
    drop(st);
    counters(
        db,
        "counters",
        &[
            "accepted_events",
            "duplicates",
            "claims",
            "fairness_claims",
            "dense_group_seed_claims",
            "completed_attempts",
            "operator_retries",
            "lease_recoveries",
            "overflow_batches",
            "unaccepted_events",
            "ordinary_byte_reserve_refusals",
        ],
        &b,
    )?;
    counters(
        db,
        "notification_counters",
        &["published", "failed", "batch_requests_published", "batch_requests_failed", "batch_requests_rate_limited"],
        &b,
    )?;
    counters(db, "detection_failures", &["failed_requests"], &b)?;
    counters(db, "manager_wire_failures", &["failed_requests"], &b)?;
    let refusal_total = refusal_history(db, &b)?;
    for t in ["detection_origin", "manager_wire_origin", "detection_checkpoint"] {
        require(
            db.query_row(&format!("SELECT count(*) FROM {t} WHERE typeof(id)='integer' AND id=1"), [], |r| {
                r.get::<_, i64>(0)
            })? == 1,
            ROW_ERROR,
        )?;
    }
    let queue_rows = queue(db, &b)?;
    let notification_rows = notifications(db, &b)?;
    let replay_rows = replays(db, &b)?;
    // Shared complete checkpoint/evidence/source/wire/Detector/findings checks.
    let detection = crate::durable::read_detection(db, 1)?;
    let refusals = detection.get("refusals").and_then(Value::as_u64).ok_or(Error::new(ROW_ERROR))?;
    let restarts = detection.get("restarts").and_then(Value::as_u64).ok_or(Error::new(ROW_ERROR))?;
    let revision: i64 = db.query_row("SELECT revision FROM detection_checkpoint WHERE id=1", [], |r| r.get(0))?;
    require(
        revision >= 0
            && refusal_total == u128::from(refusals)
            && u128::from(refusals) + u128::from(restarts) <= revision as u128,
        "manager_snapshot_refusal_history",
    )?;
    tick(&b)?;
    let (build, checkpoint_sha256): (Vec<u8>, String) =
        db.query_row("SELECT body,digest FROM detection_checkpoint WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let v = json(&build, crate::durable::MAX_CHECKPOINT_BYTES)?;
    require(spud_proto::canonical::to_vec(&v) == build, ROW_ERROR)?;
    let build = v.get("build").and_then(Value::as_str).ok_or(Error::new(ROW_ERROR))?.to_owned();
    require(hash(&build) && hash(&checkpoint_sha256), ROW_ERROR)?;
    tx.rollback()?;
    let summary = SnapshotSummary {
        facts: ManagerFacts { build, schema_sha256, checkpoint_sha256 },
        queue_rows,
        notification_rows,
        replay_rows,
    };
    tick(&b)?;
    Ok(summary)
}
fn counters(db: &Db, table: &str, names: &[&str], b: &Budget) -> Result<()> {
    let name = if table.ends_with("failures") { "code,count" } else { "name,value" };
    let mut st = db.prepare(&format!("SELECT {name} FROM {table}"))?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        tick(b)?;
        require(names.contains(&text(r, 0, 80)?), ROW_ERROR)?;
        integer(r, 1)?;
    }
    Ok(())
}
fn queue(db: &Db, b: &Budget) -> Result<u64> {
    let mut st = db.prepare("SELECT * FROM events ORDER BY id")?;
    let mut rows = st.query([])?;
    let mut n = 0;
    while let Some(r) = rows.next()? {
        tick(b)?;
        n += 1;
        let id = text(r, 0, 68)?;
        require(event_id(id), ROW_ERROR)?;
        let body = canonical(text(r, 1, 65536)?, 65536)?;
        let digest = text(r, 2, 64)?;
        require(
            hash(digest)
                && spud_proto::digest::digest_value(&body).as_str() == digest
                && body.get("event_id").and_then(Value::as_str) == Some(id),
            ROW_ERROR,
        )?;
        let mut without = body.as_object().ok_or(Error::new(ROW_ERROR))?.clone();
        without.remove("event_id");
        require(id == format!("evt-{}", spud_proto::digest::digest_map(&without)), ROW_ERROR)?;
        let alert = spud_ingest::intake::to_alert(body.as_object().ok_or(Error::new(ROW_ERROR))?)
            .map_err(|e| Error::new(e.code()))?;
        require(
            body.get("offline_replay").and_then(|v| v.get("schema")).and_then(Value::as_str) == Some(crate::VERSION)
                && alert.test_event == Some(true),
            ROW_ERROR,
        )?;
        let expected = spud_core::queue::priority::priority(
            body.as_object().ok_or(Error::new(ROW_ERROR))?,
            spud_proto::types::Timestamp::from_secs_f64(time(r, 4)?).map_err(|_| Error::new(ROW_ERROR))?,
        )?;
        require(integer(r, 3)? == i64::from(expected.score), ROW_ERROR)?;
        time(r, 4)?;
        time(r, 5)?;
        let state = text(r, 6, 20)?;
        let attempts = integer(r, 7)?;
        require(attempts <= 3 && (state != "pending" || attempts < 3), ROW_ERROR)?;
        if state == "processing" {
            require(attempts > 0 && token(text(r, 8, 32)?), ROW_ERROR)?;
            time(r, 9)?;
        } else {
            require(nullable(r, 8)? && nullable(r, 9)?, ROW_ERROR)?;
        }
        require(matches!(state, "pending" | "processing" | "needs_review" | "incomplete"), ROW_ERROR)?;
        if nullable(r, 10)? {
            require(matches!(state, "pending" | "processing"), ROW_ERROR)?;
        } else {
            require(attempts > 0, ROW_ERROR)?;
            let v = canonical(text(r, 10, 48000)?, 48000)?;
            require(v.as_object().is_some() && v.get("execution").and_then(Value::as_str) == Some("none"), ROW_ERROR)?;
            let status = v.get("status").and_then(Value::as_str);
            require(
                (state == "needs_review" && status == Some("investigated"))
                    || (matches!(state, "incomplete" | "pending" | "processing") && status == Some("incomplete")),
                ROW_ERROR,
            )?;
        }
    }
    let mut st = db.prepare("SELECT id,body_digest,archived FROM archived_events")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        tick(b)?;
        require(event_id(text(r, 0, 68)?) && hash(text(r, 1, 64)?), ROW_ERROR)?;
        time(r, 2)?;
    }
    let overlap: bool =
        db.query_row("SELECT EXISTS(SELECT 1 FROM archived_events a JOIN events e ON e.id=a.id)", [], |r| r.get(0))?;
    require(!overlap, ROW_ERROR)?;
    Ok(n)
}
fn replays(db: &Db, b: &Budget) -> Result<u64> {
    let mut st = db.prepare("SELECT event_id,fixture_sha256,collector_id FROM manager_replay_sources")?;
    let mut rows = st.query([])?;
    let mut n = 0;
    while let Some(r) = rows.next()? {
        tick(b)?;
        n += 1;
        let id = text(r, 0, 68)?;
        require(event_id(id) && hash(text(r, 1, 64)?), ROW_ERROR)?;
        let collector = text(r, 2, 80)?;
        spud_proto::types::text::label(collector, 80).map_err(|e| Error::new(e.code()))?;
        let hot: Option<String> =
            db.query_row("SELECT body FROM events WHERE id=?1", [id], |r| r.get(0)).map(Some).or_else(|e| {
                if matches!(e, spud_store::rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) }
            })?;
        if let Some(hot) = hot {
            require(
                json(hot.as_bytes(), 65536)?.get("collector_id").and_then(Value::as_str) == Some(collector),
                ROW_ERROR,
            )?;
        } else {
            require(
                db.query_row("SELECT EXISTS(SELECT 1 FROM archived_events WHERE id=?1)", [id], |r| r.get(0))?,
                ROW_ERROR,
            )?;
        }
    }
    Ok(n)
}
// Every actual refusal/restart consumes one signed-i64 checkpoint revision.
// Thus current-format history cannot conceal increments beyond an i64 counter
// saturation. Counts are summed in Rust u128, never SQLite SUM or reconstruction.
fn refusal_history(db: &Db, b: &Budget) -> Result<u128> {
    let mut statement =
        db.prepare("SELECT code,count,first_digest,last_digest FROM detection_refusals ORDER BY code")?;
    let mut rows = statement.query([])?;
    let mut total = 0_u128;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        tick(b)?;
        count += 1;
        require(count <= 11, ROW_ERROR)?;
        let code = text(row, 0, 64)?;
        require(
            matches!(
                code,
                "invalid_limits"
                    | "capacity_exhausted"
                    | "unknown_peer"
                    | "enrollment_conflict"
                    | "invalid_epoch"
                    | "monotonic_regression"
                    | "invalid_boundary"
                    | "invalid_event"
                    | "operator_import_unverified"
                    | "detection_replay_conflict"
                    | "detection_evidence_capacity"
            ),
            ROW_ERROR,
        )?;
        let n = integer(row, 1)?;
        let first = text(row, 2, 64)?;
        let last = text(row, 3, 64)?;
        require(n > 0 && hash(first) && hash(last) && (n != 1 || first == last), ROW_ERROR)?;
        if code == "enrollment_conflict" {
            let expected = spud_proto::digest::sha256_hex(b"enrollment_refusal");
            require(first == expected.as_str() && last == expected.as_str(), ROW_ERROR)?;
        }
        total = total.checked_add(n as u128).ok_or(Error::new(ROW_ERROR))?;
    }
    Ok(total)
}

#[derive(Debug)]
struct Notice {
    severity: String,
    state: String,
    attempts: i64,
    attempted: Option<f64>,
    lease: Option<String>,
    until: Option<f64>,
    batch: Option<String>,
    published: Option<f64>,
    last_error: Option<String>,
    test: bool,
}
fn notifications(db: &Db, b: &Budget) -> Result<u64> {
    let single_only = db.query_row("SELECT count(*) FROM notification_batches", [], |r| r.get::<_, i64>(0))? == 0;
    let mut notices = BTreeMap::new();
    let mut st = db.prepare("SELECT * FROM notifications ORDER BY event_id")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        tick(b)?;
        let id = text(r, 0, 68)?.to_owned();
        let severity = text(r, 1, 8)?.to_owned();
        let state = text(r, 2, 20)?.to_owned();
        require(
            event_id(&id)
                && matches!(severity.as_str(), "high" | "critical")
                && matches!(state.as_str(), "pending" | "held_stale" | "publishing" | "published" | "failed"),
            ROW_ERROR,
        )?;
        time(r, 3)?;
        let attempts = integer(r, 4)?;
        require(attempts <= 3, ROW_ERROR)?;
        time(r, 5)?;
        let attempted = optional_time(r, 6)?;
        let lease = if nullable(r, 7)? {
            None
        } else {
            let t = text(r, 7, 32)?;
            require(token(t), ROW_ERROR)?;
            Some(t.to_owned())
        };
        let until = optional_time(r, 8)?;
        let published = optional_time(r, 9)?;
        let last_error = if nullable(r, 10)? {
            None
        } else {
            let error = text(r, 10, 80)?;
            require(matches!(error, "publication_failed" | "delivery_uncertain_after_restart"), ROW_ERROR)?;
            Some(error.to_owned())
        };
        let test = integer(r, 11)?;
        require(test == 1, ROW_ERROR)?;
        let batch = if nullable(r, 12)? {
            None
        } else {
            let s = text(r, 12, 38)?;
            require(s.strip_prefix("batch-").is_some_and(token), ROW_ERROR)?;
            Some(s.to_owned())
        };
        require((attempts == 0) == attempted.is_none(), ROW_ERROR)?;
        require((state == "publishing") == lease.is_some() && (state == "publishing") == until.is_some(), ROW_ERROR)?;
        require((state == "published") == published.is_some(), ROW_ERROR)?;
        require((state != "failed" || attempts == 3) && (state != "held_stale" || attempts == 0), ROW_ERROR)?;
        if attempts == 0 {
            require(matches!(state.as_str(), "pending" | "held_stale") && last_error.is_none(), ROW_ERROR)?;
        } else {
            require(
                match state.as_str() {
                    "published" => {
                        last_error.is_none()
                            && published
                                .zip(attempted)
                                .is_some_and(|(done, start)| done < start + spud_notify::outbox::LEASE_SECONDS)
                    }
                    "publishing" => (attempts == 1) == last_error.is_none(),
                    "pending" => attempts < spud_notify::outbox::MAX_ATTEMPTS && last_error.is_some(),
                    "failed" => last_error.is_some(),
                    _ => false,
                },
                ROW_ERROR,
            )?;
        }
        if single_only {
            require(batch.is_none(), ROW_ERROR)?;
            require(state != "pending" || attempts < spud_notify::outbox::MAX_ATTEMPTS, ROW_ERROR)?;
            if state == "publishing" {
                require(until == attempted.map(|t| t + spud_notify::outbox::LEASE_SECONDS), ROW_ERROR)?;
            }
        } else if attempts > 0 {
            require(batch.is_some(), "manager_snapshot_unsupported_mixed_publication")?;
        }
        let body: Option<String> =
            db.query_row("SELECT body FROM events WHERE id=?1", [&id], |r| r.get(0)).map(Some).or_else(|e| {
                if matches!(e, spud_store::rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) }
            })?;
        if let Some(body) = body {
            let v = json(body.as_bytes(), 65536)?;
            require(
                v.get("detector_severity").and_then(Value::as_str) == Some(&severity)
                    && v.get("test_event") == Some(&true.into()),
                ROW_ERROR,
            )?;
        } else {
            require(
                db.query_row("SELECT EXISTS(SELECT 1 FROM archived_events WHERE id=?1)", [&id], |r| r.get(0))?,
                ROW_ERROR,
            )?;
        }
        notices.insert(
            id,
            Notice {
                severity,
                state,
                attempts,
                attempted,
                lease,
                until,
                batch,
                published,
                last_error,
                test: test == 1,
            },
        );
    }
    if single_only {
        single_history(db, &notices, b)?;
        return Ok(notices.len() as u64);
    }
    let mut st = db.prepare("SELECT * FROM notification_batches ORDER BY id")?;
    let mut rows = st.query([])?;
    let mut claims: BTreeMap<String, BTreeMap<i64, BatchClaimFact>> = BTreeMap::new();
    let mut expected_requests = BTreeMap::new();
    let mut member_scans = 0;
    while let Some(row) = rows.next()? {
        tick(b)?;
        let id = text(row, 0, 38)?;
        require(id.strip_prefix("batch-").is_some_and(token), ROW_ERROR)?;
        let created = time(row, 1)?;
        let until = time(row, 2)?;
        require(until == created + spud_notify::outbox::LEASE_SECONDS, ROW_ERROR)?;
        let state = text(row, 3, 20)?;
        require(matches!(state, "publishing" | "published" | PROVIDER_ACCEPTED | "failed" | "uncertain"), ROW_ERROR)?;
        let value = canonical(text(row, 4, 8192)?, 8192)?;
        let members = value.as_array().ok_or(Error::new(ROW_ERROR))?;
        require((1..=24).contains(&members.len()), ROW_ERROR)?;
        let first = members.first().ok_or(Error::new(ROW_ERROR))?;
        let lead = first.get("event_id").and_then(Value::as_str).ok_or(Error::new(ROW_ERROR))?;
        let lead_severity = first.get("severity").and_then(Value::as_str).ok_or(Error::new(ROW_ERROR))?;
        require(
            expected_requests.insert((lead.to_owned(), created.to_bits()), lead_severity.to_owned()).is_none(),
            ROW_ERROR,
        )?;
        let published = optional_time(row, 5)?;
        require(matches!(state, "published" | PROVIDER_ACCEPTED) == published.is_some(), ROW_ERROR)?;
        require(published.is_none_or(|done| done < until), ROW_ERROR)?;
        let mut seen = BTreeSet::new();
        for member in members {
            tick(b)?;
            member_scans += 1;
            require(member_scans <= 3000, "manager_snapshot_limit")?;
            let object = member.as_object().ok_or(Error::new(ROW_ERROR))?;
            require(
                object.keys().map(String::as_str).eq(["attempts", "event_id", "severity", "test_event"]),
                ROW_ERROR,
            )?;
            let event = member.get("event_id").and_then(Value::as_str).ok_or(Error::new(ROW_ERROR))?;
            let ordinal = member.get("attempts").and_then(Value::as_i64).ok_or(Error::new(ROW_ERROR))?;
            let severity = member.get("severity").and_then(Value::as_str).ok_or(Error::new(ROW_ERROR))?;
            require(
                event_id(event)
                    && (1..=3).contains(&ordinal)
                    && matches!(severity, "high" | "critical")
                    && member.get("test_event") == Some(&true.into())
                    && seen.insert(event),
                ROW_ERROR,
            )?;
            let notice = notices.get(event).ok_or(Error::new(ROW_ERROR))?;
            require(notice.severity == severity && notice.test && ordinal <= notice.attempts, ROW_ERROR)?;
            let producer = spud_notify::outbox::Member {
                attempts: ordinal,
                event_id: event.into(),
                severity: severity.into(),
                test_event: true,
            };
            require(
                spud_proto::canonical::to_vec_serialize(&producer).map_err(|_| Error::new(ROW_ERROR))?
                    == spud_proto::canonical::to_vec(member),
                ROW_ERROR,
            )?;
            let fact = BatchClaimFact { id: id.to_owned(), created, until, state: state.to_owned(), published };
            require(claims.entry(event.to_owned()).or_default().insert(ordinal, fact).is_none(), ROW_ERROR)?;
        }
    }
    for (id, notice) in &notices {
        tick(b)?;
        let history = claims.get(id);
        if notice.attempts == 0 {
            require(history.is_none() && notice.batch.is_none(), ROW_ERROR)?;
            continue;
        }
        let history = history.ok_or(Error::new(ROW_ERROR))?;
        require(history.keys().copied().eq(1..=notice.attempts), ROW_ERROR)?;
        let mut previous_time = None;
        for (ordinal, fact) in history {
            tick(b)?;
            require(
                previous_time.is_none_or(|old| fact.created - old >= spud_notify::outbox::MIN_SPACING_SECONDS),
                ROW_ERROR,
            )?;
            previous_time = Some(fact.created);
            if *ordinal < notice.attempts {
                require(matches!(fact.state.as_str(), "failed" | "uncertain"), ROW_ERROR)?;
            }
        }
        let latest = history.get(&notice.attempts).ok_or(Error::new(ROW_ERROR))?;
        require(
            notice.batch.as_deref() == Some(latest.id.as_str()) && notice.attempted == Some(latest.created),
            ROW_ERROR,
        )?;
        match latest.state.as_str() {
            "publishing" => {
                let lease = latest.id.strip_prefix("batch-").ok_or(Error::new(ROW_ERROR))?;
                let prior_error = if notice.attempts == 1 {
                    None
                } else {
                    let prior = history.get(&(notice.attempts - 1)).ok_or(Error::new(ROW_ERROR))?;
                    Some(if prior.state == "failed" {
                        "publication_failed"
                    } else {
                        "delivery_uncertain_after_restart"
                    })
                };
                require(
                    notice.state == "publishing"
                        && notice.lease.as_deref() == Some(lease)
                        && notice.until == Some(latest.until)
                        && notice.last_error.as_deref() == prior_error,
                    ROW_ERROR,
                )?;
            }
            // The notices of a batch a provider took are plainly `published` too.
            "published" | PROVIDER_ACCEPTED => require(
                notice.state == "published" && notice.published == latest.published && notice.last_error.is_none(),
                ROW_ERROR,
            )?,
            "failed" | "uncertain" => {
                let expected_state =
                    if notice.attempts == spud_notify::outbox::MAX_ATTEMPTS { "failed" } else { "pending" };
                let error =
                    if latest.state == "failed" { "publication_failed" } else { "delivery_uncertain_after_restart" };
                require(notice.state == expected_state && notice.last_error.as_deref() == Some(error), ROW_ERROR)?;
            }
            _ => return Err(Error::new(ROW_ERROR)),
        }
    }
    let mut statement = db.prepare("SELECT seq,event_id,attempted FROM notification_attempts ORDER BY seq")?;
    let mut rows = statement.query([])?;
    let mut max = 0;
    let mut schedule = RequestSchedule::default();
    while let Some(row) = rows.next()? {
        tick(b)?;
        let seq = integer(row, 0)?;
        require(seq > max && notices.contains_key(text(row, 1, 68)?), ROW_ERROR)?;
        max = seq;
        let attempted = time(row, 2)?;
        let severity = expected_requests
            .remove(&(text(row, 1, 68)?.to_owned(), attempted.to_bits()))
            .ok_or(Error::new(ROW_ERROR))?;
        let used = schedule.admit(attempted)?;
        require(used < spud_notify::outbox::CRITICAL_RESERVE_FROM as usize || severity == "critical", ROW_ERROR)?;
    }
    require(expected_requests.is_empty(), ROW_ERROR)?;
    schedule.check_active_notices(&notices, b)?;
    attempt_sequence(db, max, b)?;
    Ok(notices.len() as u64)
}
#[derive(Debug)]
struct BatchClaimFact {
    id: String,
    created: f64,
    until: f64,
    state: String,
    published: Option<f64>,
}
#[derive(Default)]
struct RequestSchedule {
    previous: Option<f64>,
    recent: std::collections::VecDeque<f64>,
}
impl RequestSchedule {
    fn admit(&mut self, attempted: f64) -> Result<usize> {
        require(
            self.previous.is_none_or(|old| attempted - old >= spud_notify::outbox::MIN_SPACING_SECONDS),
            ROW_ERROR,
        )?;
        while self.recent.front().is_some_and(|old| *old <= attempted - spud_notify::outbox::RATE_WINDOW_SECONDS) {
            self.recent.pop_front();
        }
        let used = self.recent.len();
        require(used < spud_notify::outbox::RATE_WINDOW_REQUESTS as usize, ROW_ERROR)?;
        self.previous = Some(attempted);
        self.recent.push_back(attempted);
        Ok(used)
    }

    // Each recorded request ran all-notice expiry recovery before claiming.
    // A lease created by that same latest request did not exist at its prelude;
    // only a genuinely later request can prove recovery. No wall clock is used.
    fn check_active_notices(&self, notices: &BTreeMap<String, Notice>, b: &Budget) -> Result<()> {
        for notice in notices.values() {
            tick(b)?;
            if notice.state == "publishing" {
                let latest = self.previous.ok_or(Error::new(ROW_ERROR))?;
                let claimed = notice.attempted.ok_or(Error::new(ROW_ERROR))?;
                let until = notice.until.ok_or(Error::new(ROW_ERROR))?;
                require(claimed <= latest && (claimed == latest || until > latest), ROW_ERROR)?;
            }
        }
        Ok(())
    }
}
fn attempt_sequence(db: &Db, max: i64, b: &Budget) -> Result<()> {
    let mut statement = db.prepare("SELECT name,seq FROM sqlite_sequence")?;
    let mut rows = statement.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        tick(b)?;
        count += 1;
        require(count == 1 && text(row, 0, 64)? == "notification_attempts" && integer(row, 1)? >= max, ROW_ERROR)?;
    }
    require(max == 0 || count == 1, ROW_ERROR)
}
// No batch rows/pointers: each request is one complete single claim. Sequence
// order, not completion-time ordering, binds the latest retained attempt.
fn single_history(db: &Db, notices: &BTreeMap<String, Notice>, b: &Budget) -> Result<()> {
    let mut seen: BTreeMap<String, (i64, Option<f64>)> = BTreeMap::new();
    let mut statement = db.prepare("SELECT seq,event_id,attempted FROM notification_attempts ORDER BY seq")?;
    let mut rows = statement.query([])?;
    let mut max = 0;
    let mut schedule = RequestSchedule::default();
    while let Some(row) = rows.next()? {
        tick(b)?;
        let seq = integer(row, 0)?;
        let id = text(row, 1, 68)?;
        require(seq > max && notices.contains_key(id), ROW_ERROR)?;
        max = seq;
        let attempted = time(row, 2)?;
        schedule.admit(attempted)?;
        let record = seen.entry(id.to_owned()).or_insert((0, None));
        record.0 += 1;
        require(record.0 <= spud_notify::outbox::MAX_ATTEMPTS, ROW_ERROR)?;
        record.1 = Some(attempted);
    }
    for (id, notice) in notices {
        tick(b)?;
        let (count, last) = seen.get(id).copied().unwrap_or((0, None));
        require(notice.attempts == count && notice.attempted == last && notice.batch.is_none(), ROW_ERROR)?;
    }
    schedule.check_active_notices(notices, b)?;
    attempt_sequence(db, max, b)
}

/// Real adapter; spud-backup has no dependency on spudd and no default verifier.
pub struct OfflineManagerVerifier;
impl ManagerVerifier for OfflineManagerVerifier {
    fn verify(&self, db: &mut Db, budget: &Budget) -> std::result::Result<ManagerFacts, spud_backup::BackupError> {
        validate_snapshot_queue_with_budget(db, budget)
            .map(|s| s.facts)
            .map_err(|e| spud_backup::BackupError::rejected(e.code()))
    }
}
