//! Move completed cases to bounded local cold storage without deleting evidence
//! (`retention.py`).
//!
//! Atomic attached-database transactions require on-disk DELETE journals on both
//! databases. Pending work and unfinished notifications remain in the hot queue.
//! This archive is on the same VM and does not replace an independent backup.
//!
//! **Lock rule.** Python `retention.private_file` opened and closed a descriptor on
//! the existing cold database, dropping any POSIX lock this process held on it.
//! Here the cold file is checked with lstat only and attached through
//! `spud_store::Db::attach` (O_EXCL creation if missing, identity re-checked).

use crate::cases::{Case, MAX_EVENT_BYTES, MAX_RESULT_BYTES, parse_result, validate_id};
use crate::error::{CasesError, Result};
use crate::queue::HotQueue;
use crate::sql::{self, SqlRow, reject};
use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use spud_proto::{Map, Value};
use spud_store::fs::{self as pfs, ModeRule};
use spud_store::{DbPath, JournalMode, OpenOptions, StoreError};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Maximum archived (cold) records, counted by hot-queue markers.
pub const MAX_ARCHIVED: i64 = 100_000;
/// Cold archive byte budget.
pub const MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum age of a pressure-archived record.
pub const PRESSURE_MIN_AGE: f64 = 300.0;
/// Bound on notification attempt rows copied per case (Rust-only guard).
pub const MAX_DELIVERY_ATTEMPTS: usize = 10_000;
/// Bound on one archived record read back (Rust-only guard).
pub const MAX_ARCHIVED_RECORD_BYTES: i64 = 1024 * 1024;
/// Cold `events` DDL (Python, byte-for-byte apart from the schema prefix).
pub const COLD_EVENTS_SQL: &str = "CREATE TABLE IF NOT EXISTS cold.events(
          id TEXT PRIMARY KEY, body TEXT NOT NULL, body_digest TEXT NOT NULL,
          state TEXT NOT NULL, attempts INTEGER NOT NULL, result TEXT,
          created REAL NOT NULL, updated REAL NOT NULL, archived REAL NOT NULL,
          notification TEXT, delivery_attempts TEXT NOT NULL, record_digest TEXT NOT NULL)";

/// Signature IDs eligible for pressure archiving (`auth_groups.SUCCESS_RULES`).
pub const SUCCESS_RULES: [&str; 4] = ["5715", "5501", "5502", "5402"];

/// Shortest hold before a finished case may leave the hot queue.
pub const MIN_AGE_SECONDS: i64 = 3600;

/// Options for [`archive_completed`].
#[derive(Clone, Debug, PartialEq)]
pub struct RetentionOptions {
    /// Minimum age in seconds (at least [`MIN_AGE_SECONDS`]).
    pub age_seconds: i64,
    /// Records per pass (`1..=100`).
    pub limit: i64,
    /// Allow pressure archiving of recent low-severity authentication records.
    pub pressure: bool,
    /// Collector whose records pressure archiving may move early (from the site file).
    /// Empty (the default) matches nothing, so pressure archiving moves no recent record.
    pub pressure_collector: String,
    /// Capacity (clamped to [`MAX_ARCHIVED`]; lower only for tests/drills).
    pub max_archived: i64,
}

impl Default for RetentionOptions {
    fn default() -> Self {
        RetentionOptions {
            age_seconds: 7 * 86_400,
            limit: 100,
            pressure: false,
            pressure_collector: String::new(),
            max_archived: MAX_ARCHIVED,
        }
    }
}

/// Result of one retention pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveOutcome {
    /// Records moved to cold storage.
    pub archived: usize,
    /// Always false: evidence is moved, never deleted.
    pub evidence_deleted: bool,
    /// Whether the pressure rule was in effect.
    pub pressure: bool,
}

impl ArchiveOutcome {
    /// Python's result dict.
    pub fn to_value(&self) -> Value {
        Value::Object(spud_proto::map_of([
            ("status", Value::from("ok")),
            ("archived", Value::from(self.archived)),
            ("evidence_deleted", Value::Bool(self.evidence_deleted)),
            ("pressure", Value::Bool(self.pressure)),
        ]))
    }
}

/// Python `retention.under_pressure`: live pages (free pages are reusable), not
/// the file high-water mark.
pub fn under_pressure(conn: &Connection, max_events: i64) -> Result<bool> {
    let rows = sql::query_i64(conn, "SELECT count(*) FROM events", [])?;
    let pages = sql::query_i64(conn, "PRAGMA page_count", [])?;
    let free = sql::query_i64(conn, "PRAGMA freelist_count", [])?;
    let maximum = sql::query_i64(conn, "PRAGMA max_page_count", [])?;
    let used = pages.saturating_sub(free);
    Ok(rows >= (max_events / 2).max(1) || (used as f64) >= (maximum as f64) * 0.60)
}

/// Python `auth_groups.eligible`: a low-severity local authentication success
/// from the development manager, which pressure archiving may move early.
pub fn pressure_eligible(event: &Value, collector: &str) -> bool {
    let Some(e) = event.as_object() else { return false };
    let s = |k: &str| e.get(k).and_then(Value::as_str);
    let raw = match e.get("detector_severity_raw") {
        Some(Value::Number(n)) => n.as_i64(),
        _ => None,
    };
    let meta_ok = match e.get("source_metadata") {
        Some(Value::Object(m)) => {
            let agent = m.get("agent_id_claim").and_then(Value::as_str);
            agent.is_some_and(|a| (3..=8).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_digit()))
                && m.get("manager_name_claim").and_then(Value::as_str).is_some()
        }
        _ => false,
    };
    s("source_format") == Some("wazuh-alert")
        && !collector.is_empty()
        && s("collector_id") == Some(collector)
        && s("provenance") == Some("verified_local_manager_file")
        && s("detector_severity") == Some("low")
        && raw.is_some_and(|r| (0..=3).contains(&r))
        && s("signature_id").is_some_and(|sid| SUCCESS_RULES.contains(&sid))
        && s("action") == Some("observed")
        && e.get("test_event") != Some(&Value::Bool(true))
        && meta_ok
}

fn sql_row_values(row: &SqlRow, names: &[&str]) -> Result<Vec<SqlValue>> {
    names.iter().map(|n| sql::column(row, n).cloned().ok_or(reject("archive_schema"))).collect()
}

/// Check the cold path's location against the queue file, lstat only:
/// same inode or different filesystem is `archive_location`.
fn check_location(main: &Path, cold: &Path) -> Result<()> {
    let main_meta = std::fs::symlink_metadata(main)?;
    match std::fs::symlink_metadata(cold) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CasesError::Store(StoreError::Symlink));
            }
            if (meta.dev(), meta.ino()) == (main_meta.dev(), main_meta.ino()) || meta.dev() != main_meta.dev() {
                return Err(reject("archive_location"));
            }
            pfs::check_private_meta(&meta, ModeRule::ExactlyOwnerRw).map_err(|e| match e {
                StoreError::Symlink => CasesError::Store(e),
                _ => reject("archive_file_permissions"),
            })?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = cold.parent().ok_or(reject("archive_location"))?;
            let pmeta = std::fs::symlink_metadata(parent)?;
            if pmeta.dev() != main_meta.dev() {
                return Err(reject("archive_location"));
            }
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Python `retention.archive_completed`: move up to `limit` completed cases
/// (`needs_review`/`incomplete`) older than `age_seconds` (or, under real
/// pressure, eligible low-severity authentication records older than 300 s) to
/// the cold archive in one atomic transaction across both databases. Records
/// with pending or publishing notifications stay hot.
pub fn archive_completed<Q: HotQueue + ?Sized>(
    queue: &mut Q,
    cold: &Path,
    now: f64,
    opts: RetentionOptions,
) -> Result<ArchiveOutcome> {
    if !now.is_finite() || now < 0.0 {
        return Err(reject("invalid_timestamp"));
    }
    if opts.age_seconds < MIN_AGE_SECONDS || !(1..=100).contains(&opts.limit) {
        return Err(reject("retention_options"));
    }
    let max_archived = opts.max_archived.clamp(0, MAX_ARCHIVED);
    let max_events = queue.max_events();
    let pressure = opts.pressure && under_pressure(queue.db_mut(), max_events)?;
    let effective_age = if pressure { PRESSURE_MIN_AGE } else { opts.age_seconds as f64 };
    let age = opts.age_seconds as f64;
    if !queue.db_mut().is_autocommit() {
        return Err(reject("retention_transaction_active"));
    }
    let cold_abs = std::path::absolute(cold)?;
    let cold_path = DbPath::new(&cold_abs)?;
    match pfs::check_private_dir(cold_path.parent()) {
        Ok(_) => {}
        Err(StoreError::Missing | StoreError::Io(_)) => return Err(CasesError::Store(StoreError::Missing)),
        Err(_) => return Err(reject("archive_directory_permissions")),
    }
    let main_path = queue.db_mut().path().as_path().to_path_buf();
    check_location(&main_path, cold_path.as_path())?;
    let journal: String = queue.db_mut().query_row("PRAGMA main.journal_mode", [], |r| r.get(0))?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err(reject("archive_requires_delete_journal"));
    }
    let attach_opts = OpenOptions { journal_mode: JournalMode::Delete, ..OpenOptions::python_shared() };
    if let Err(e) = queue.db_mut().attach(&cold_path, "cold", &attach_opts) {
        // An attach that failed at its journal step is still attached, and would refuse every
        // later pass. (An alias already in use was not attached here, so it is left alone.)
        if !matches!(e, StoreError::InvalidAlias) {
            let _ = queue.db_mut().detach("cold");
        }
        return Err(match e {
            StoreError::JournalMode => reject("archive_journal"),
            StoreError::HardLinked | StoreError::BadMode | StoreError::WrongOwner | StoreError::NotRegular => {
                reject("archive_file_permissions")
            }
            other => CasesError::Store(other),
        });
    }
    let result = archive_attached(
        queue,
        &cold_path,
        now,
        age,
        effective_age,
        pressure,
        &opts.pressure_collector,
        opts.limit,
        max_archived,
    );
    let db = queue.db_mut();
    if !db.is_autocommit() {
        let _ = db.execute_batch("ROLLBACK");
    }
    let detached = db.detach("cold");
    let outcome = result?;
    detached?;
    Ok(outcome)
}

/// Charge variable-sized values before copying out of SQLite. An oversized row
/// aborts the transaction so the selection cannot silently skip it.
fn source_rows(
    db: &Connection,
    query: &str,
    params: impl rusqlite::Params,
    max_rows: usize,
    limit_code: &'static str,
    mut remaining: usize,
) -> Result<Vec<SqlRow>> {
    use rusqlite::types::ValueRef;
    let mut statement = db.prepare(query)?;
    let mut rows = statement.query(params)?;
    let mut selected = Vec::new();
    while let Some(row) = rows.next()? {
        if selected.len() >= max_rows {
            return Err(reject(limit_code));
        }
        for column in 0..row.as_ref().column_count() {
            if let ValueRef::Text(bytes) | ValueRef::Blob(bytes) = row.get_ref(column)? {
                remaining = remaining.checked_sub(bytes.len()).ok_or(reject("case_size_limit"))?;
            }
        }
        selected.push(sql::read_row(row)?);
    }
    Ok(selected)
}

#[allow(clippy::too_many_arguments)]
fn archive_attached<Q: HotQueue + ?Sized>(
    queue: &mut Q,
    cold_path: &DbPath,
    now: f64,
    age: f64,
    effective_age: f64,
    pressure: bool,
    pressure_collector: &str,
    limit: i64,
    max_archived: i64,
) -> Result<ArchiveOutcome> {
    // Db::attach just checked the cold inode. Keep its registered identity and
    // re-check both paths with lstat only. No descriptor may be closed here.
    let identity = |path: &DbPath| -> Result<_> {
        pfs::check_private_dir(path.parent())?;
        Ok(pfs::inode_of(&pfs::check_private_file(path.as_path(), ModeRule::ExactlyOwnerRw)?))
    };
    let cold_inode = identity(cold_path)?;
    if !spud_store::registry::is_open(cold_inode) {
        return Err(reject("archive_location"));
    }
    {
        let db = queue.db_mut();
        db.execute_batch("PRAGMA main.synchronous=FULL; PRAGMA cold.synchronous=FULL;")?;
        let page = sql::query_i64(db, "PRAGMA cold.page_size", [])?.max(512);
        let pages = i64::try_from(MAX_BYTES).unwrap_or(i64::MAX) / page;
        db.execute_batch(&format!("PRAGMA cold.max_page_count={pages}"))?;
        db.execute_batch(COLD_EVENTS_SQL)?;
    }
    let mut moved = 0usize;
    queue.db_mut().execute_batch("BEGIN IMMEDIATE")?;
    let rows = {
        let db = queue.db_mut();
        // Besides body and result the projection has a 128-character ID,
        // a SHA-256 digest and a state. Numeric columns do not consume text bytes.
        let max_text = (MAX_EVENT_BYTES + MAX_RESULT_BYTES + 1024) as usize;
        source_rows(
            db,
            "SELECT e.id,e.body,e.body_digest,e.state,e.attempts,e.result,e.created,e.updated FROM main.events e
              WHERE e.state IN ('needs_review','incomplete') AND
              (e.updated<=?1 OR (?2 AND e.updated<=?3
                AND json_extract(e.body,'$.source_format')='wazuh-alert'
                AND json_extract(e.body,'$.collector_id')=?5
                AND json_extract(e.body,'$.provenance')='verified_local_manager_file'
                AND json_extract(e.body,'$.detector_severity')='low'
                AND json_extract(e.body,'$.signature_id') IN ('5715','5501','5502','5402')))
              AND NOT EXISTS(SELECT 1 FROM notifications n WHERE n.event_id=e.id AND n.state IN ('pending','publishing'))
              ORDER BY e.updated,e.id LIMIT ?4",
            rusqlite::params![now - age, pressure && !pressure_collector.is_empty(), now - effective_age, limit, pressure_collector],
            100,
            "retention_options",
            limit as usize * max_text,
        )?
    };
    let mut selected = Vec::with_capacity(rows.len());
    for row in rows {
        let updated = sql::column_number(&row, "updated").ok_or(reject("archive_evidence_integrity"))?;
        let body_text = sql::column_text(&row, "body").ok_or(reject("archive_evidence_integrity"))?;
        let body = sql::strict_json(body_text, &sql::BODY_LIMITS)?;
        if updated <= now - age || pressure_eligible(&body, pressure_collector) {
            selected.push((row, body));
        }
    }
    {
        let db = queue.db_mut();
        let markers = sql::query_i64(db, "SELECT count(*) FROM archived_events", [])?;
        if markers.saturating_add(selected.len() as i64) > max_archived {
            return Err(reject("archive_capacity_preserve_hot_cases"));
        }
    }
    for (row, body) in &selected {
        let db = queue.db_mut();
        let id = sql::column_text(row, "id").ok_or(reject("archive_evidence_integrity"))?.to_owned();
        validate_id(&id)?;
        let body_digest = sql::column_text(row, "body_digest").map(str::to_owned);
        // A matching digest alone does not associate this body with this queue row.
        // Do not relocate a case which the reader or backup validator cannot recover.
        if !sql::digest_matches(body, body_digest.as_deref())
            || body.get("event_id").and_then(Value::as_str) != Some(id.as_str())
            || !["created", "updated"].iter().all(|key| sql::column_number(row, key).is_some_and(|t| t >= 0.0))
        {
            return Err(reject("archive_evidence_integrity"));
        }
        parse_result(sql::column(row, "result").ok_or(reject("archive_evidence_integrity"))?)?;
        let notice = source_rows(
            db,
            "SELECT * FROM notifications WHERE event_id=?1",
            [&id],
            1,
            "archive_evidence_integrity",
            MAX_ARCHIVED_RECORD_BYTES as usize,
        )?;
        let notification = match notice.into_iter().next() {
            Some(n) => SqlValue::Text(sql::canonical(&Value::Object(sql::row_to_map(&n)?))),
            None => SqlValue::Null,
        };
        let attempts = source_rows(
            db,
            "SELECT * FROM notification_attempts WHERE event_id=?1 ORDER BY attempted",
            [&id],
            MAX_DELIVERY_ATTEMPTS,
            "archive_delivery_attempts_limit",
            MAX_ARCHIVED_RECORD_BYTES as usize,
        )?;
        let attempts: Vec<Value> =
            attempts.iter().map(|r| sql::row_to_map(r).map(Value::Object)).collect::<Result<_>>()?;
        let mut values =
            sql_row_values(row, &["id", "body", "body_digest", "state", "attempts", "result", "created", "updated"])?;
        values.push(SqlValue::Real(now));
        values.push(notification);
        values.push(SqlValue::Text(sql::canonical(&Value::Array(attempts))));
        let names = crate::segments::COLUMNS;
        let mut record = Map::new();
        for (name, value) in names.iter().zip(values.iter()) {
            record.insert((*name).to_owned(), sql::owned_to_value(value)?);
        }
        let sha = spud_proto::digest::digest_map(&record).as_str().to_owned();
        values.push(SqlValue::Text(sha.clone()));
        // No INSERT OR REPLACE: any unexpected prior archive is a conflict.
        db.execute(
            "INSERT INTO cold.events VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            rusqlite::params_from_iter(values.iter()),
        )?;
        let retained = archive_row(db, &id, true)?.ok_or(reject("archive_readback_integrity"))?;
        let mut check = sql::row_to_map(&retained)?;
        let stored = check.remove("record_digest");
        let stored = stored.as_ref().and_then(Value::as_str);
        if stored != Some(spud_proto::digest::digest_map(&check).as_str()) || stored != Some(sha.as_str()) {
            return Err(reject("archive_readback_integrity"));
        }
        db.execute("INSERT INTO main.archived_events VALUES(?1,?2,?3)", rusqlite::params![id, body_digest, now])?;
        let removed = db.execute("DELETE FROM main.events WHERE id=?1", [&id])?;
        let marker = sql::query_one(
            db,
            "SELECT 1 FROM main.archived_events WHERE id=?1 AND body_digest=?2 AND archived=?3",
            rusqlite::params![id, body_digest, now],
        )?;
        if removed != 1 || marker.is_none() {
            return Err(reject("archive_readback_integrity"));
        }
        // All notification delivery metadata was retained in the cold record.
        db.execute("DELETE FROM notifications WHERE event_id=?1", [&id])?;
        db.execute(
            "DELETE FROM notification_attempts WHERE event_id=?1 AND attempted<?2",
            rusqlite::params![id, now - 86_400.0],
        )?;
        moved += 1;
    }
    let count = i64::try_from(moved).unwrap_or(i64::MAX);
    queue.count("archived_cases", count)?;
    if pressure {
        queue.count("pressure_archived_cases", count)?;
    }
    let db = queue.db_mut();
    if identity(db.path())? != db.inode() || identity(cold_path)? != cold_inode {
        return Err(reject("archive_location"));
    }
    db.execute_batch("COMMIT")?;
    Ok(ArchiveOutcome { archived: moved, evidence_deleted: false, pressure })
}

/// The same bound applies at admission, point read, batch copy and final segment validation.
/// Include *all* columns, and bound the SELECT itself so a changed row is never read unchecked.
fn archive_row(conn: &Connection, event_id: &str, attached: bool) -> Result<Option<SqlRow>> {
    let table = if attached { "cold.events" } else { "main.events" };
    let lengths = crate::segments::record_bytes_sql();
    let row = sql::query_one(
        conn,
        &format!("SELECT * FROM {table} WHERE id=?1 AND ({lengths})<=?2"),
        rusqlite::params![event_id, MAX_ARCHIVED_RECORD_BYTES],
    )?;
    if row.is_none() && sql::query_one(conn, &format!("SELECT 1 FROM {table} WHERE id=?1"), [event_id])?.is_some() {
        return Err(reject("case_size_limit"));
    }
    Ok(row)
}

/// Python `retention.archived_case`: digest-verified read of one cold record.
pub fn archived_case(conn: &Connection, event_id: &str) -> Result<Case> {
    let row = archive_row(conn, event_id, false)?.ok_or(reject("unknown_archived_event"))?;
    let mut record = sql::row_to_map(&row)?;
    let expected = record.remove("record_digest");
    let body_text = record.get("body").and_then(Value::as_str).ok_or(reject("archive_readback_integrity"))?;
    let body = sql::strict_json(body_text, &sql::BODY_LIMITS)?;
    if expected.as_ref().and_then(Value::as_str) != Some(spud_proto::digest::digest_map(&record).as_str())
        || !sql::digest_matches(&body, record.get("body_digest").and_then(Value::as_str))
        || body.get("event_id").and_then(Value::as_str) != Some(event_id)
    {
        return Err(reject("archive_readback_integrity"));
    }
    let result = match record.get("result") {
        Some(Value::String(s)) if !s.is_empty() => Some(sql::strict_json(s, &sql::RESULT_LIMITS)?),
        Some(Value::Null | Value::String(_)) | None => None,
        // Python: `strict_json(record['result']) if record['result'] else None`
        // on a non-text value raises TypeError.
        Some(_) => return Err(reject("archive_readback_integrity")),
    };
    Ok(Case {
        event: body,
        state: record.get("state").cloned().unwrap_or(Value::Null),
        attempts: record.get("attempts").cloned().unwrap_or(Value::Null),
        result,
        archived_at: Some(record.get("archived").cloned().unwrap_or(Value::Null)),
        archive_record: None,
    })
}
