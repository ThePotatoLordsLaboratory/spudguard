//! Bounded immutable archive parts; source removal is atomic with cataloging
//! (`archive_segments.py`).
//!
//! A part is a fresh SQLite file holding a verified snapshot (or bounded batch)
//! of cold-archive rows, published under its own sha256 name and registered in
//! `catalog.sqlite`. Sealing removes exactly the snapshot's source rows and hot
//! markers in one transaction across the queue, archive, catalog and part, after
//! comparing every column. There is no age-based deletion, network access,
//! model invocation or scheduler.
//!
//! Lock rule: databases are opened only through spud-store. Parts are hashed with
//! `read_private_file_bounded`, which refuses inodes open as databases in this
//! process, and the catalog is created with `O_EXCL` instead of Python's
//! open/close of a possibly live file.

use crate::cases::Case;
use crate::deadline::{self, Deadline, budget};
use crate::error::{CasesError, Result};
use crate::queue::HotQueue;
use crate::sql::{self, FileSignature, SqlRow, private_meta, reject, store_check_code};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::types::Value as SqlValue;
use spud_proto::digest::{ContentChain, Sha256Hex};
use spud_proto::{Map, Value};
use spud_store::fs as pfs;
use spud_store::{Create, Db, DbPath, JournalMode, OpenOptions, StoreError, open_ro, open_rw};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Maximum parts in one store.
pub const MAX_PARTS: i64 = 4096;
/// Maximum bytes of all parts.
pub const MAX_STORE_BYTES: i64 = 16 * 1024 * 1024 * 1024;
/// Catalog byte budget.
pub const CATALOG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum bytes of one part (and of the active archive).
pub const MAX_BYTES: u64 = crate::retention::MAX_BYTES;
/// Maximum records of one part.
pub const MAX_ARCHIVED: i64 = crate::retention::MAX_ARCHIVED;
/// Cold record columns, in table order.
pub const COLUMNS: [&str; 12] = [
    "id",
    "body",
    "body_digest",
    "state",
    "attempts",
    "result",
    "created",
    "updated",
    "archived",
    "notification",
    "delivery_attempts",
    "record_digest",
];
/// Catalog columns, in table order.
pub const CATALOG_COLUMNS: [&str; 7] = ["sha256", "bytes", "records", "content_digest", "prepared", "sealed", "phase"];
/// Part `events` DDL (Python, byte-for-byte).
pub const EVENTS_SQL: &str = "CREATE TABLE events(
    id TEXT PRIMARY KEY, body TEXT NOT NULL, body_digest TEXT NOT NULL,
    state TEXT NOT NULL, attempts INTEGER NOT NULL, result TEXT,
    created REAL NOT NULL, updated REAL NOT NULL, archived REAL NOT NULL,
    notification TEXT, delivery_attempts TEXT NOT NULL, record_digest TEXT NOT NULL)";
const CATALOG_SQL: &str = "CREATE TABLE IF NOT EXISTS segments(
            sha256 TEXT PRIMARY KEY, bytes INTEGER NOT NULL, records INTEGER NOT NULL,
            content_digest TEXT NOT NULL, prepared REAL NOT NULL, sealed REAL,
            phase TEXT NOT NULL CHECK(phase IN ('prepared','sealed')));
        CREATE UNIQUE INDEX IF NOT EXISTS single_prepared ON segments(phase) WHERE phase='prepared';";
/// Maximum directory entries scanned in a segment directory (Rust-only bound).
pub const MAX_DIRECTORY_ENTRIES: usize = MAX_PARTS as usize + 64;
const MAX_STAGED: usize = 8;
const BACKUP_PAGES: i32 = 256;
const MAX_BUSY_RETRIES: u32 = 300;

/// Catalog phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Copied and verified; source rows still present.
    Prepared,
    /// Source rows removed atomically with this registration.
    Sealed,
}

impl Phase {
    /// Stored text.
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Prepared => "prepared",
            Phase::Sealed => "sealed",
        }
    }
}

/// One validated catalog row.
#[derive(Clone, Debug, PartialEq)]
pub struct CatalogRow {
    /// sha256 of the part file (also its name).
    pub sha256: String,
    /// Part file size.
    pub bytes: i64,
    /// Records in the part.
    pub records: i64,
    /// Content chain digest over `(id, record_digest)`.
    pub content_digest: String,
    /// Preparation time.
    pub prepared: f64,
    /// Seal time.
    pub sealed: Option<f64>,
    /// Phase.
    pub phase: Phase,
}

fn real_or_int(v: Option<&SqlValue>) -> Option<f64> {
    match v {
        Some(SqlValue::Integer(i)) => Some(*i as f64),
        Some(SqlValue::Real(f)) => Some(*f),
        _ => None,
    }
}

impl CatalogRow {
    /// Strict parse (Python `SegmentReader.__init__` row checks).
    pub fn parse(row: &SqlRow) -> Result<Self> {
        let bad = || reject("segment_catalog_schema");
        let sha256 = sql::column_text(row, "sha256").ok_or_else(bad)?.to_owned();
        if !sql::is_hex(&sha256, 64) {
            return Err(reject("segment_id"));
        }
        let int = |name: &str| match sql::column(row, name) {
            Some(SqlValue::Integer(i)) => Some(*i),
            _ => None,
        };
        let bytes = int("bytes").filter(|b| *b > 0 && *b as u64 <= MAX_BYTES).ok_or_else(bad)?;
        let records = int("records").filter(|r| (1..=MAX_ARCHIVED).contains(r)).ok_or_else(bad)?;
        let phase = match sql::column_text(row, "phase") {
            Some("prepared") => Phase::Prepared,
            Some("sealed") => Phase::Sealed,
            _ => return Err(bad()),
        };
        let content_digest =
            sql::column_text(row, "content_digest").filter(|d| sql::is_hex(d, 64)).ok_or_else(bad)?.to_owned();
        let time_ok = |t: f64| t.is_finite() && t >= 0.0;
        let prepared = real_or_int(sql::column(row, "prepared")).filter(|t| time_ok(*t)).ok_or_else(bad)?;
        let sealed = match sql::column(row, "sealed") {
            Some(SqlValue::Null) if phase == Phase::Prepared => None,
            other if phase == Phase::Sealed => Some(real_or_int(other).filter(|t| time_ok(*t)).ok_or_else(bad)?),
            _ => return Err(bad()),
        };
        Ok(CatalogRow { sha256, bytes, records, content_digest, prepared, sealed, phase })
    }

    /// Python's receipt dict.
    pub fn to_value(&self) -> Value {
        let float = |f: f64| Value::from_f64(f).unwrap_or(Value::Null);
        Value::Object(spud_proto::map_of([
            ("sha256", Value::from(self.sha256.as_str())),
            ("bytes", Value::from(self.bytes)),
            ("records", Value::from(self.records)),
            ("content_digest", Value::from(self.content_digest.as_str())),
            ("prepared", float(self.prepared)),
            ("sealed", self.sealed.map_or(Value::Null, float)),
            ("phase", Value::from(self.phase.as_str())),
        ]))
    }
}

/// Verified facts of a part database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// Record count.
    pub records: i64,
    /// Content chain digest.
    pub content_digest: String,
}

/// Cached proof of a verified part: file signature plus catalog facts.
pub type PartSignature = (FileSignature, i64, i64, String);

/// Verified-part cache, shareable between readers of one queue.
#[derive(Clone, Default, Debug)]
pub struct SharedCache(Arc<Mutex<HashMap<String, PartSignature>>>);

impl SharedCache {
    fn with<R>(&self, f: impl FnOnce(&mut HashMap<String, PartSignature>) -> R) -> R {
        let mut guard = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    }
    fn get(&self, sha: &str) -> Option<PartSignature> {
        self.with(|m| m.get(sha).cloned())
    }
    fn insert(&self, sha: &str, sig: PartSignature) {
        self.with(|m| {
            if m.len() >= MAX_PARTS as usize {
                m.clear();
            }
            m.insert(sha.to_owned(), sig);
        });
    }
    /// Cached proofs.
    pub fn len(&self) -> usize {
        self.with(|m| m.len())
    }
    /// True if nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Capacity limits (only ever lowered from the constants, for drills and tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentLimits {
    /// Maximum parts.
    pub max_parts: i64,
    /// Maximum bytes of all parts.
    pub max_store_bytes: i64,
}

impl Default for SegmentLimits {
    fn default() -> Self {
        SegmentLimits { max_parts: MAX_PARTS, max_store_bytes: MAX_STORE_BYTES }
    }
}

impl SegmentLimits {
    fn clamped(self) -> Self {
        SegmentLimits {
            max_parts: self.max_parts.clamp(0, MAX_PARTS),
            max_store_bytes: self.max_store_bytes.clamp(0, MAX_STORE_BYTES),
        }
    }
}

/// Points where tests inject faults (process exit, clock jumps, file swaps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Created,
    Published,
    Unlinked,
    Cataloged,
    BackupStep,
    SealChecked,
    SealBeforeDifferences,
    SealBeforeDeleteCold,
    SealBeforeCatalogUpdate,
}

#[cfg(test)]
pub(crate) type Hook = Arc<dyn Fn(Stage) + Send + Sync>;

fn absolute(path: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(path)?)
}

/// Python `file_digest`: sha256 and size of a private part file, refusing
/// changed files and inodes open as databases in this process.
pub fn file_digest(path: &Path, deadline: Option<&Deadline>) -> Result<(String, u64)> {
    budget(deadline)?;
    let parent = path.parent().ok_or(reject("segment_permissions"))?;
    private_meta(parent, true, "segment_permissions")?;
    let before = private_meta(path, false, "segment_permissions")?;
    if before.size() > MAX_BYTES {
        return Err(reject("segment_size_limit"));
    }
    let mut file = pfs::open_regular_reader(path)?;
    if sql::signature(&file.metadata()?) != sql::signature(&before) {
        return Err(reject("segment_changed"));
    }
    let mut hash = spud_proto::digest::Sha256Hasher::new();
    let mut size = 0u64;
    let mut block = [0u8; 65536];
    loop {
        budget(deadline)?;
        let n = std::io::Read::read(&mut file, &mut block)?;
        if n == 0 {
            break;
        }
        size = size.saturating_add(n as u64);
        if size > MAX_BYTES {
            return Err(reject("segment_size_limit"));
        }
        hash.update(block.get(..n).ok_or(reject("segment_changed"))?);
    }
    if size != before.size()
        || sql::signature(&file.metadata()?) != sql::signature(&before)
        || sql::signature(&private_meta(path, false, "segment_permissions")?) != sql::signature(&before)
    {
        return Err(reject("segment_changed"));
    }
    budget(deadline)?;
    Ok((hash.finish().as_str().to_owned(), size))
}

/// Python `read_connection`: a query-only, bounded connection to an existing
/// private database; never creates.
pub fn read_connection(path: &Path, deadline: Option<&Deadline>) -> Result<Db> {
    budget(deadline)?;
    let path = absolute(path)?;
    let parent = path.parent().ok_or(reject("segment_permissions"))?;
    private_meta(parent, true, "segment_permissions")?;
    let before = private_meta(&path, false, "segment_permissions")?;
    let mut opts = OpenOptions::read_only();
    if let Some(d) = deadline {
        opts.busy_timeout = d.remaining();
    }
    let mut db = open_ro(&DbPath::new(&path)?, &opts).map_err(|e| store_check_code(e, "segment_permissions"))?;
    let after = private_meta(&path, false, "segment_permissions")?;
    if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
        return Err(reject("segment_changed"));
    }
    if let Some(d) = deadline {
        deadline::install_progress(&mut db, d)?;
    }
    Ok(db)
}

fn table_columns(conn: &rusqlite::Connection, table: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        if out.len() > 64 {
            return Err(reject("segment_schema"));
        }
        out.push(r.get::<_, String>(1)?);
    }
    Ok(out)
}

fn same_columns(found: &[String], expected: &[&str]) -> bool {
    found.len() == expected.len() && found.iter().zip(expected).all(|(a, b)| a == b)
}

/// Byte accounting shared with archive admission and point reads. BLOB length includes embedded NULs.
pub(crate) fn record_bytes_sql() -> String {
    COLUMNS.iter().map(|c| format!("coalesce(length(CAST({c} AS BLOB)),0)")).collect::<Vec<_>>().join("+")
}

/// Python `validate_database`: schema, integrity and every record's digests,
/// identity and times; returns the record count and content digest.
pub fn validate_database(path: &Path, deadline: Option<&Deadline>) -> Result<Facts> {
    let db = read_connection(path, deadline)?;
    // Both active cold archives and immutable parts use these exact producer
    // constraints. Column names alone do not prove uniqueness or nullability.
    let normalize = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let expected: BTreeSet<_> = [
        ("table".to_owned(), "events".to_owned(), "events".to_owned(), Some(normalize(EVENTS_SQL))),
        ("index".to_owned(), "sqlite_autoindex_events_1".to_owned(), "events".to_owned(), None),
    ]
    .into_iter()
    .collect();
    let mut schema = db.prepare("SELECT substr(type,1,9),substr(name,1,65),substr(tbl_name,1,65),CASE WHEN length(CAST(sql AS BLOB))<=4096 THEN sql END FROM sqlite_schema LIMIT 4")?;
    let actual = schema
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?.map(|s| normalize(&s)),
            ))
        })?
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    let mut integrity = db.prepare("PRAGMA integrity_check")?;
    let mut checks = integrity.query([])?;
    if actual != expected
        || checks.next()?.map(|r| r.get::<_, String>(0)).transpose()?.as_deref() != Some("ok")
        || checks.next()?.is_some()
    {
        return Err(reject("segment_schema"));
    }
    // The bounded exact DDL gate precedes materializing column metadata.
    if !same_columns(&table_columns(&db, "events")?, &COLUMNS) {
        return Err(reject("segment_schema"));
    }
    // Refuse oversized stored rows before materializing their TEXT columns.
    let lengths = record_bytes_sql();
    let too_large: i64 = db.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM events WHERE ({lengths})>?1)"),
        [crate::retention::MAX_ARCHIVED_RECORD_BYTES],
        |r| r.get(0),
    )?;
    if too_large != 0 {
        return Err(reject("case_size_limit"));
    }
    let mut count = 0_i64;
    let mut previous_id: Option<String> = None;
    let mut chain = ContentChain::new();
    let mut stmt = db.prepare("SELECT * FROM events ORDER BY id")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        budget(deadline)?;
        count += 1;
        if count > MAX_ARCHIVED {
            return Err(reject("segment_record_limit"));
        }
        let row = sql::read_row(r)?;
        let (id, expected) = validate_record(&row)?;
        if previous_id.as_ref().is_some_and(|previous| previous >= &id) {
            return Err(reject("duplicate_segment_event"));
        }
        previous_id = Some(id.clone());
        chain.push(&id, &expected);
    }
    Ok(Facts { records: count, content_digest: chain.finish().as_str().to_owned() })
}

fn validate_record(row: &SqlRow) -> Result<(String, Sha256Hex)> {
    let bad = || reject("segment_record_integrity");
    let mut record = sql::row_to_map(row)?;
    let expected = match record.remove("record_digest") {
        Some(Value::String(s)) => s,
        _ => return Err(bad()),
    };
    let body = match record.get("body") {
        Some(Value::String(b)) if b.len() as i64 <= crate::cases::MAX_EVENT_BYTES => b.clone(),
        _ => return Err(bad()),
    };
    match record.get("result") {
        Some(Value::Null) => {}
        Some(Value::String(r)) if r.len() as i64 <= crate::cases::MAX_RESULT_BYTES => {}
        _ => return Err(bad()),
    }
    if !matches!(record.get("state").and_then(Value::as_str), Some("needs_review" | "incomplete")) {
        return Err(bad());
    }
    if spud_proto::digest::digest_map(&record).as_str() != expected {
        return Err(bad());
    }
    let event = sql::strict_json(&body, &sql::BODY_LIMITS)?;
    if !sql::digest_matches(&event, record.get("body_digest").and_then(Value::as_str)) {
        return Err(bad());
    }
    let id = record.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
    let event_id = event.as_object().and_then(|e| e.get("event_id")).and_then(Value::as_str);
    if event_id != Some(id.as_str()) || !sql::is_event_id(&id) {
        return Err(reject("segment_event_identity"));
    }
    for key in ["created", "updated", "archived"] {
        let ok = match record.get(key) {
            Some(Value::Number(n)) => n.to_f64_lossy().is_some_and(|t| t.is_finite() && t >= 0.0),
            _ => false,
        };
        if !ok {
            return Err(reject("segment_record_time"));
        }
    }
    let digest = Sha256Hex::parse(&expected).map_err(|_| bad())?;
    Ok((id, digest))
}

/// Python `copy_batch`: copy a bounded selection into a fresh database; never
/// modify the source. Actual allocated pages are checked after each insert; a
/// savepoint excludes the first row that would exceed the byte ceiling.
fn copy_batch(
    source: &Db,
    output: &mut Db,
    max_records: i64,
    max_bytes: i64,
    deadline: Option<&Deadline>,
) -> Result<()> {
    budget(deadline)?;
    if let Some(d) = deadline {
        deadline::install_progress(output, d)?;
    }
    source.execute_batch("BEGIN")?;
    let result = copy_batch_inner(source, output, max_records, max_bytes, deadline);
    if !output.is_autocommit() {
        let _ = output.execute_batch("ROLLBACK");
    }
    let _ = deadline::remove_progress(output);
    let _ = source.execute_batch("ROLLBACK");
    result
}

fn copy_batch_inner(
    source: &Db,
    output: &mut Db,
    max_records: i64,
    max_bytes: i64,
    deadline: Option<&Deadline>,
) -> Result<()> {
    if !same_columns(&table_columns(source, "events")?, &COLUMNS) {
        return Err(reject("segment_schema"));
    }
    let page = sql::query_i64(output, "PRAGMA page_size", [])?;
    output.execute_batch(EVENTS_SQL)?;
    output.execute_batch("BEGIN IMMEDIATE")?;
    let lengths = record_bytes_sql();
    let select_row = format!("SELECT {} FROM events WHERE id=?1", COLUMNS.join(","));
    let insert = format!(
        "INSERT INTO events VALUES({})",
        (1..=COLUMNS.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(",")
    );
    let mut selected = 0_i64;
    {
        // Length predicates avoid materializing a row larger than the entire
        // batch budget. Such a first row is preserved and reported explicitly.
        let mut ids = source.prepare(&format!("SELECT id,({lengths}) AS bytes FROM events ORDER BY id LIMIT ?1"))?;
        let mut rows = ids.query([max_records])?;
        while let Some(identity) = rows.next()? {
            budget(deadline)?;
            let bytes: i64 = identity.get(1)?;
            if bytes > crate::retention::MAX_ARCHIVED_RECORD_BYTES {
                return Err(reject("case_size_limit"));
            }
            if bytes > max_bytes {
                if selected == 0 {
                    return Err(reject("segment_batch_record_size"));
                }
                break;
            }
            let id: SqlValue = identity.get(0)?;
            let values: Vec<SqlValue> = source.query_row(&select_row, [&id], |r| {
                (0..COLUMNS.len()).map(|i| r.get::<_, SqlValue>(i)).collect::<rusqlite::Result<Vec<_>>>()
            })?;
            output.execute_batch("SAVEPOINT selected_row")?;
            output.execute(&insert, rusqlite::params_from_iter(values.iter()))?;
            let size = sql::query_i64(output, "PRAGMA page_count", [])?.saturating_mul(page);
            if size > max_bytes {
                output.execute_batch("ROLLBACK TO selected_row; RELEASE selected_row;")?;
                if selected == 0 {
                    return Err(reject("segment_batch_record_size"));
                }
                break;
            }
            output.execute_batch("RELEASE selected_row")?;
            selected += 1;
        }
    }
    budget(deadline)?;
    output.execute_batch("COMMIT")?;
    if selected == 0 {
        return Err(reject("empty_archive_segment"));
    }
    Ok(())
}

/// Shared catalog state of readers and the writer.
struct Catalog {
    directory: PathBuf,
    path: PathBuf,
    db: Db,
    cache: SharedCache,
    deadline: Option<Deadline>,
    digests: AtomicU64,
}

impl Catalog {
    fn part_path(&self, sha: &str) -> Result<PathBuf> {
        if !sql::is_hex(sha, 64) {
            return Err(reject("segment_id"));
        }
        Ok(self.directory.join(format!("{sha}.sqlite")))
    }

    /// Python `check`: verify a part against its catalog row (cached by file signature).
    fn check(&self, row: &CatalogRow, deadline: Option<&Deadline>) -> Result<PartSignature> {
        let deadline = deadline.or(self.deadline.as_ref());
        budget(deadline)?;
        let path = self.part_path(&row.sha256)?;
        let info = private_meta(&path, false, "segment_permissions")?;
        let sig: PartSignature = (sql::signature(&info), row.bytes, row.records, row.content_digest.clone());
        if self.cache.get(&row.sha256).as_ref() == Some(&sig) {
            return Ok(sig);
        }
        self.digests.fetch_add(1, Ordering::Relaxed);
        let (sha, size) = file_digest(&path, deadline)?;
        if sha != row.sha256 || i64::try_from(size).ok() != Some(row.bytes) {
            return Err(reject("segment_file_integrity"));
        }
        let facts = validate_database(&path, deadline)?;
        if facts.records != row.records || facts.content_digest != row.content_digest {
            return Err(reject("segment_catalog_integrity"));
        }
        self.cache.insert(&row.sha256, sig.clone());
        Ok(sig)
    }

    fn rows(&self, sql_text: &str) -> Result<Vec<CatalogRow>> {
        let rows = sql::query_rows(&self.db, sql_text, [], (MAX_PARTS + 1) as usize, "segment_store_capacity")?;
        rows.iter().map(CatalogRow::parse).collect()
    }

    fn sealed_rows(&self, newest_first: bool) -> Result<Vec<CatalogRow>> {
        let order = if newest_first { "sealed DESC,sha256" } else { "sealed,sha256" };
        self.rows(&format!("SELECT * FROM segments WHERE phase='sealed' ORDER BY {order} LIMIT {}", MAX_PARTS + 1))
    }

    /// Python `lookup`: verified point lookup across sealed parts.
    fn lookup(&self, event_id: &str) -> Result<Option<Case>> {
        if !sql::is_event_id(event_id) {
            return Err(reject("invalid_event_id"));
        }
        let deadline = self.deadline.as_ref();
        let mut result: Option<Case> = None;
        for row in self.sealed_rows(true)? {
            self.check(&row, deadline)?;
            let db = read_connection(&self.part_path(&row.sha256)?, deadline)?;
            let found = sql::query_one(&db, "SELECT 1 FROM events WHERE id=?1", [event_id])?.is_some();
            if found {
                let mut case = crate::retention::archived_case(&db, event_id)?;
                let record = sql::query_one(&db, "SELECT * FROM events WHERE id=?1", [event_id])?
                    .ok_or(reject("unknown_archived_event"))?;
                case.archive_record = Some(sql::row_to_map(&record)?);
                if result.is_some() {
                    return Err(reject("duplicate_segment_event"));
                }
                result = Some(case);
            }
        }
        Ok(result)
    }

    /// Python `find_digests`: `{id: body_digest}` for ids in sealed parts.
    fn find_digests(&self, event_ids: &[String]) -> Result<BTreeMap<String, String>> {
        let mut seen = BTreeSet::new();
        let ids: Vec<&String> = event_ids.iter().filter(|i| seen.insert(i.as_str())).collect();
        if ids.len() > 1000 || ids.iter().any(|i| !sql::is_event_id(i)) {
            return Err(reject("segment_lookup_budget"));
        }
        let mut found = BTreeMap::new();
        if ids.is_empty() {
            return Ok(found);
        }
        let deadline = self.deadline.as_ref();
        for row in self.sealed_rows(true)? {
            self.check(&row, deadline)?;
            let db = read_connection(&self.part_path(&row.sha256)?, deadline)?;
            for part in ids.chunks(100) {
                let marks = (1..=part.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(",");
                let mut stmt = db.prepare(&format!("SELECT id,body_digest FROM events WHERE id IN ({marks})"))?;
                let mut rows = stmt.query(rusqlite::params_from_iter(part.iter()))?;
                while let Some(r) = rows.next()? {
                    let id: String = r.get(0)?;
                    let digest: SqlValue = r.get(1)?;
                    let SqlValue::Text(digest) = digest else { return Err(reject("segment_record_integrity")) };
                    if found.insert(id, digest).is_some() {
                        return Err(reject("duplicate_segment_event"));
                    }
                }
            }
        }
        Ok(found)
    }
}

/// Validate only the bounded catalog schema, integrity and rows. Never opens
/// referenced objects. Used to reject an envelope before any object fetch.
pub fn validate_catalog(db: &rusqlite::Connection, deadline: Option<&Deadline>) -> Result<Vec<CatalogRow>> {
    budget(deadline)?;
    if !same_columns(&table_columns(db, "segments")?, &CATALOG_COLUMNS) {
        return Err(reject("segment_catalog_schema"));
    }
    let normalize = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let table = "CREATE TABLE segments(
            sha256 TEXT PRIMARY KEY, bytes INTEGER NOT NULL, records INTEGER NOT NULL,
            content_digest TEXT NOT NULL, prepared REAL NOT NULL, sealed REAL,
            phase TEXT NOT NULL CHECK(phase IN ('prepared','sealed')))";
    let index = "CREATE UNIQUE INDEX single_prepared ON segments(phase) WHERE phase='prepared'";
    let expected: BTreeSet<_> = [
        ("table".to_owned(), "segments".to_owned(), Some(normalize(table))),
        ("index".to_owned(), "single_prepared".to_owned(), Some(normalize(index))),
        ("index".to_owned(), "sqlite_autoindex_segments_1".to_owned(), None),
    ]
    .into_iter()
    .collect();
    let mut st = db.prepare("SELECT type,name,sql FROM sqlite_schema LIMIT 5")?;
    let actual = st
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?.map(|s| normalize(&s))))
        })?
        .collect::<std::result::Result<BTreeSet<_>, _>>()?;
    if actual != expected {
        return Err(reject("snapshot_catalog_schema"));
    }
    let mut check = db.prepare("PRAGMA integrity_check")?;
    let mut checks = check.query([])?;
    if checks.next()?.map(|r| r.get::<_, String>(0)).transpose()?.as_deref() != Some("ok") || checks.next()?.is_some() {
        return Err(reject("snapshot_catalog_integrity"));
    }
    let raw = sql::query_rows(
        db,
        &format!("SELECT * FROM segments ORDER BY sha256 LIMIT {}", MAX_PARTS + 1),
        [],
        MAX_PARTS as usize,
        "segment_store_capacity",
    )?;
    let rows: Vec<_> = raw.iter().map(CatalogRow::parse).collect::<Result<_>>()?;
    if rows.iter().map(|r| r.bytes).sum::<i64>() > MAX_STORE_BYTES
        || rows.iter().filter(|r| r.phase == Phase::Prepared).count() > 1
    {
        return Err(reject("segment_store_capacity"));
    }
    budget(deadline)?;
    Ok(rows)
}

/// Read existing parts; no creation, migration, sealing or deletion methods.
/// Holds one read transaction on the catalog for its whole life (a coherent
/// snapshot that also keeps a seal from committing underneath it).
pub struct SegmentReader {
    cat: Catalog,
}

impl std::fmt::Debug for SegmentReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentReader").field("directory", &self.cat.directory).finish()
    }
}

impl SegmentReader {
    /// Open an existing segment directory read-only. A missing directory or
    /// catalog is an error and nothing is created.
    pub fn open(directory: &Path, cache: Option<SharedCache>, deadline: Option<Deadline>) -> Result<Self> {
        let directory = absolute(directory)?;
        private_meta(&directory, true, "segment_permissions")?;
        let path = directory.join("catalog.sqlite");
        if private_meta(&path, false, "segment_permissions")?.size() > CATALOG_BYTES {
            return Err(reject("segment_catalog_size"));
        }
        let db = read_connection(&path, deadline.as_ref())?;
        db.execute_batch("BEGIN")?;
        validate_catalog(&db, deadline.as_ref())?;
        let cat =
            Catalog { directory, path, db, cache: cache.unwrap_or_default(), deadline, digests: AtomicU64::new(0) };
        Ok(SegmentReader { cat })
    }

    /// The segment directory.
    pub fn directory(&self) -> &Path {
        &self.cat.directory
    }

    /// Set the query budget for later calls.
    pub fn set_deadline(&mut self, deadline: Option<Deadline>) {
        self.cat.deadline = deadline;
    }

    /// The part path for a sha256.
    pub fn part_path(&self, sha: &str) -> Result<PathBuf> {
        self.cat.part_path(sha)
    }

    /// Verify a part against its catalog row.
    pub fn check(&self, row: &CatalogRow) -> Result<PartSignature> {
        self.cat.check(row, None)
    }

    /// All catalog rows of this snapshot.
    pub fn catalog(&self) -> Result<Vec<CatalogRow>> {
        self.cat.rows(&format!("SELECT * FROM segments ORDER BY sha256 LIMIT {}", MAX_PARTS + 1))
    }

    /// Sealed rows in `ORDER BY sealed, sha256` (oldest first) or newest first.
    pub fn sealed(&self, newest_first: bool) -> Result<Vec<CatalogRow>> {
        self.cat.sealed_rows(newest_first)
    }

    /// Verified point lookup.
    pub fn lookup(&self, event_id: &str) -> Result<Option<Case>> {
        self.cat.lookup(event_id)
    }

    /// `{event_id: body_digest}` for ids present in sealed parts (at most 1000 ids).
    pub fn find_digests(&self, event_ids: &[String]) -> Result<BTreeMap<String, String>> {
        self.cat.find_digests(event_ids)
    }

    /// Close, ending the catalog read transaction.
    pub fn close(self) -> Result<()> {
        let _ = self.cat.db.execute_batch("ROLLBACK");
        Ok(self.cat.db.close()?)
    }
}

/// Outcome of [`SegmentStore::seal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealOutcome {
    /// `sealed` or `already_sealed`.
    pub status: &'static str,
    /// Records relocated (or recorded, when already sealed).
    pub records: i64,
    /// Part sha256.
    pub sha256: String,
    /// Always false: evidence is relocated, never deleted.
    pub evidence_deleted: bool,
}

/// Explicit writer for a private same-filesystem archive segment directory.
pub struct SegmentStore {
    cat: Catalog,
    limits: SegmentLimits,
    #[cfg(test)]
    pub(crate) hook: Option<Hook>,
}

impl std::fmt::Debug for SegmentStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentStore").field("directory", &self.cat.directory).finish()
    }
}

struct WriterLock {
    file: spud_store::fs::PrivateAppend,
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // Explicit `flock(LOCK_UN)` before closing the descriptor: in a multi-threaded process,
        // a concurrently forked child briefly inherits this `O_CLOEXEC` descriptor until `execve`
        // finishes. Relying on `close` alone leaves the open file description's flock held until
        // exec, causing an immediate next `try_lock` to fail with `WouldBlock` (`lock_busy`).
        let _ = self.file.unlock();
    }
}

impl SegmentStore {
    /// Open (creating `0700` directory and catalog if missing) a segment store.
    pub fn open(directory: &Path) -> Result<Self> {
        let directory = absolute(directory)?;
        if !sql::lexists(&directory) {
            match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        private_meta(&directory, true, "segment_permissions")?;
        let path = directory.join("catalog.sqlite");
        let opts = OpenOptions {
            journal_mode: JournalMode::Delete,
            max_bytes: Some(CATALOG_BYTES),
            create: Create::IfMissing,
            ..OpenOptions::python_shared()
        };
        let db = open_rw(&DbPath::new(&path)?, &opts).map_err(|e| store_check_code(e, "segment_permissions"))?;
        db.execute_batch(CATALOG_SQL)?;
        Ok(SegmentStore {
            cat: Catalog {
                directory,
                path,
                db,
                cache: SharedCache::default(),
                deadline: None,
                digests: AtomicU64::new(0),
            },
            limits: SegmentLimits::default(),
            #[cfg(test)]
            hook: None,
        })
    }

    /// Lower the capacity limits (drills/tests; never above the constants).
    pub fn with_limits(mut self, limits: SegmentLimits) -> Self {
        self.limits = limits.clamped();
        self
    }

    /// Set the default deadline.
    pub fn set_deadline(&mut self, deadline: Option<Deadline>) {
        self.cat.deadline = deadline;
    }

    /// The segment directory.
    pub fn directory(&self) -> &Path {
        &self.cat.directory
    }

    /// The catalog path.
    pub fn catalog_path(&self) -> &Path {
        &self.cat.path
    }

    /// The part path for a sha256.
    pub fn part_path(&self, sha: &str) -> Result<PathBuf> {
        self.cat.part_path(sha)
    }

    /// Verified point lookup in sealed parts.
    pub fn lookup(&self, event_id: &str) -> Result<Option<Case>> {
        self.cat.lookup(event_id)
    }

    /// `{event_id: body_digest}` for ids in sealed parts.
    pub fn find_digests(&self, event_ids: &[String]) -> Result<BTreeMap<String, String>> {
        self.cat.find_digests(event_ids)
    }

    /// All catalog rows.
    pub fn catalog(&self) -> Result<Vec<CatalogRow>> {
        self.cat.rows(&format!("SELECT * FROM segments ORDER BY sha256 LIMIT {}", MAX_PARTS + 1))
    }

    #[cfg(test)]
    pub(crate) fn catalog_db(&self) -> &Db {
        &self.cat.db
    }

    #[cfg(test)]
    pub(crate) fn digests_computed(&self) -> u64 {
        self.cat.digests.load(Ordering::Relaxed)
    }

    /// Close the catalog connection.
    pub fn close(self) -> Result<()> {
        Ok(self.cat.db.close()?)
    }

    fn fault(&self, stage: Stage) {
        #[cfg(test)]
        if let Some(hook) = &self.hook {
            hook(stage);
        }
        let _ = stage;
    }

    /// Exclusive, non-blocking writer lock (`writer.lock`, flock).
    fn lock(&self) -> Result<WriterLock> {
        let path = self.cat.directory.join("writer.lock");
        let file = pfs::open_private_append(&path).map_err(|e| store_check_code(e, "segment_permissions"))?;
        match file.try_lock() {
            Ok(()) => Ok(WriterLock { file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(CasesError::Busy),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    fn list_directory(&self) -> Result<Vec<(String, PathBuf)>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.cat.directory)? {
            let entry = entry?;
            if out.len() >= MAX_DIRECTORY_ENTRIES {
                return Err(reject("segment_directory_limit"));
            }
            let name = entry.file_name().to_str().map(str::to_owned).ok_or(reject("segment_staging_name"))?;
            out.push((name, entry.path()));
        }
        Ok(out)
    }

    /// Python `recover_staging`: remove interrupted staging copies, only after
    /// checking every authoritative store. A `.prepare-*` file is never a source
    /// for sealing. Caller holds `writer.lock`.
    fn recover_staging(&self, archive_path: &Path, deadline: Option<&Deadline>) -> Result<()> {
        budget(deadline)?;
        let entries = self.list_directory()?;
        let staged: Vec<&(String, PathBuf)> = entries.iter().filter(|(n, _)| n.starts_with(".prepare-")).collect();
        if staged.is_empty() {
            return Ok(());
        }
        if staged.len() > MAX_STAGED {
            return Err(reject("segment_staging_limit"));
        }
        let mut staged_inodes = Vec::new();
        for (name, path) in &staged {
            if !staged_name(name) {
                return Err(reject("segment_staging_name"));
            }
            let meta = private_meta(path, false, "segment_permissions")?;
            staged_inodes.push(((meta.dev(), meta.ino()), path.clone()));
        }
        validate_database(archive_path, deadline)?;
        let known: BTreeMap<String, CatalogRow> = self.catalog()?.into_iter().map(|r| (r.sha256.clone(), r)).collect();
        for row in known.values() {
            self.cat.check(row, deadline)?;
        }
        let mut removed_early = BTreeSet::new();
        for (name, path) in &entries {
            let Some(stem) = name.strip_suffix(".sqlite") else { continue };
            if name == "catalog.sqlite" || name.starts_with(".prepare-") || known.contains_key(stem) {
                continue;
            }
            self.part_path(stem)?;
            // A crash between publication (link) and staging removal leaves the
            // staging name as a second link to the hash-named object. Removing
            // that name first loses nothing (the inode stays reachable under its
            // content-hash name) and lets the object be verified with one link.
            let meta = private_meta(path, false, "segment_permissions")?;
            for (inode, staged_path) in &staged_inodes {
                if *inode == (meta.dev(), meta.ino()) {
                    std::fs::remove_file(staged_path)?;
                    removed_early.insert(staged_path.clone());
                }
            }
            if !removed_early.is_empty() {
                pfs::sync_dir(&self.cat.directory)?;
            }
            if file_digest(path, deadline)?.0 != stem {
                return Err(reject("segment_file_integrity"));
            }
            validate_database(path, deadline)?;
        }
        budget(deadline)?;
        for (_, path) in staged {
            if !removed_early.contains(path) {
                std::fs::remove_file(path)?;
            }
        }
        pfs::sync_dir(&self.cat.directory)?;
        Ok(())
    }

    /// Python `prepare`: copy and verify a snapshot (or, with `max_records` and
    /// `max_bytes`, a bounded batch) of the active archive into a new part and
    /// register it as `prepared`. Never removes a source record. An existing
    /// prepared part (or a published orphan) is finished first, and must fit the
    /// requested batch limits.
    pub fn prepare(
        &mut self,
        archive_path: &Path,
        now: f64,
        deadline: Option<&Deadline>,
        max_records: Option<i64>,
        max_bytes: Option<i64>,
    ) -> Result<CatalogRow> {
        let deadline = deadline.cloned().or_else(|| self.cat.deadline.clone());
        let deadline = deadline.as_ref();
        budget(deadline)?;
        let batch = match (max_records, max_bytes) {
            (None, None) => None,
            (Some(r), Some(b)) if (1..=MAX_ARCHIVED).contains(&r) && (16_384..=MAX_BYTES as i64).contains(&b) => {
                Some((r, b))
            }
            _ => return Err(reject("segment_batch_options")),
        };
        if !now.is_finite() || now < 0.0 {
            return Err(reject("invalid_timestamp"));
        }
        let archive_path = absolute(archive_path)?;
        let _lock = self.lock()?;
        let previous = deadline::busy_timeout_ms(&self.cat.db)?;
        if let Some(d) = deadline {
            let remaining = i64::try_from(d.remaining().as_millis()).unwrap_or(i64::MAX);
            deadline::install_progress(&mut self.cat.db, d)?;
            self.cat
                .db
                .busy_timeout(Duration::from_millis(u64::try_from(previous.min(remaining).max(0)).unwrap_or(0)))?;
        }
        let result = self.prepare_locked(&archive_path, now, deadline, batch);
        if deadline.is_some() {
            let _ = deadline::remove_progress(&mut self.cat.db);
            let _ = self.cat.db.busy_timeout(Duration::from_millis(u64::try_from(previous.max(0)).unwrap_or(0)));
        }
        result
    }

    fn prepare_locked(
        &mut self,
        archive_path: &Path,
        now: f64,
        deadline: Option<&Deadline>,
        batch: Option<(i64, i64)>,
    ) -> Result<CatalogRow> {
        let bound = |bytes: i64, records: i64| -> Result<()> {
            if let Some((max_records, max_bytes)) = batch
                && (records > max_records || bytes > max_bytes)
            {
                return Err(reject("segment_prepared_exceeds_batch"));
            }
            Ok(())
        };
        self.recover_staging(archive_path, deadline)?;
        let existing = self.cat.rows("SELECT * FROM segments WHERE phase='prepared'")?;
        if let Some(row) = existing.into_iter().next() {
            bound(row.bytes, row.records)?;
            self.cat.check(&row, deadline)?;
            return Ok(row);
        }
        let (count, total): (i64, i64) =
            self.cat.db.query_row("SELECT count(*),coalesce(sum(bytes),0) FROM segments", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        if count >= self.limits.max_parts {
            return Err(reject("segment_store_capacity"));
        }
        let known: BTreeSet<String> = self.catalog()?.into_iter().map(|r| r.sha256).collect();
        let orphans: Vec<(String, PathBuf)> = self
            .list_directory()?
            .into_iter()
            .filter(|(n, _)| n.ends_with(".sqlite") && n != "catalog.sqlite")
            .filter(|(n, _)| n.strip_suffix(".sqlite").is_some_and(|stem| !known.contains(stem)))
            .collect();
        if orphans.len() > 1 {
            return Err(reject("multiple_orphan_segments"));
        }
        if let Some((name, path)) = orphans.first() {
            let stem = name.strip_suffix(".sqlite").unwrap_or_default().to_owned();
            self.part_path(&stem)?;
            let (sha, size) = file_digest(path, deadline)?;
            if sha != stem {
                return Err(reject("segment_file_integrity"));
            }
            let facts = validate_database(path, deadline)?;
            let size = i64::try_from(size).map_err(|_| reject("segment_size_limit"))?;
            if facts.records == 0 || total.saturating_add(size) > self.limits.max_store_bytes {
                return Err(reject("segment_store_capacity"));
            }
            bound(size, facts.records)?;
            pfs::sync_dir(&self.cat.directory)?;
            budget(deadline)?;
            self.register(&sha, size, &facts, now)?;
            let row = self.cat.rows(&format!("SELECT * FROM segments WHERE sha256='{sha}'"))?.into_iter().next();
            let row = row.ok_or(reject("segment_catalog_changed"))?;
            self.cat.check(&row, deadline)?;
            return Ok(row);
        }
        let source_info = private_meta(archive_path, false, "segment_permissions")?;
        if source_info.size() > MAX_BYTES {
            return Err(reject("segment_size_limit"));
        }
        let planned = match batch {
            Some((_, max_bytes)) => source_info.size().min(u64::try_from(max_bytes).unwrap_or(0)),
            None => source_info.size(),
        };
        if total.saturating_add(i64::try_from(planned).unwrap_or(i64::MAX)) > self.limits.max_store_bytes {
            return Err(reject("segment_store_capacity"));
        }
        let source = read_connection(archive_path, deadline)?;
        let staging = self.cat.directory.join(format!(".prepare-{}.sqlite", staging_suffix()));
        pfs::create_private_file_excl(&staging).map_err(|e| store_check_code(e, "segment_permissions"))?;
        self.fault(Stage::Created);
        let result = self.publish(&source, &staging, now, deadline, batch, total, &bound);
        drop(source);
        if sql::lexists(&staging) {
            let _ = std::fs::remove_file(&staging);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn publish(
        &mut self,
        source: &Db,
        staging: &Path,
        now: f64,
        deadline: Option<&Deadline>,
        batch: Option<(i64, i64)>,
        total: i64,
        bound: &dyn Fn(i64, i64) -> Result<()>,
    ) -> Result<CatalogRow> {
        {
            let opts = OpenOptions {
                journal_mode: JournalMode::Delete,
                max_bytes: Some(MAX_BYTES),
                create: Create::Never,
                ..OpenOptions::python_shared()
            };
            let mut output = open_rw(&DbPath::new(staging)?, &opts)?;
            match batch {
                Some((max_records, max_bytes)) => copy_batch(source, &mut output, max_records, max_bytes, deadline)?,
                None => self.backup_into(source, &mut output, deadline)?,
            }
            output.close()?;
        }
        let facts = validate_database(staging, deadline)?;
        if facts.records == 0 {
            return Err(reject("empty_archive_segment"));
        }
        let (sha, size) = file_digest(staging, deadline)?;
        let size = i64::try_from(size).map_err(|_| reject("segment_size_limit"))?;
        bound(size, facts.records)?;
        if total.saturating_add(size) > self.limits.max_store_bytes {
            return Err(reject("segment_store_capacity"));
        }
        let target = self.part_path(&sha)?;
        if sql::lexists(&target) {
            let (existing, existing_size) = file_digest(&target, deadline)?;
            if existing != sha || i64::try_from(existing_size).ok() != Some(size) {
                return Err(reject("segment_file_integrity"));
            }
        } else {
            // A hard link publishes without ever replacing an existing name. SQLite
            // already fsynced the staging file at commit (synchronous=FULL).
            std::fs::hard_link(staging, &target)?;
        }
        self.fault(Stage::Published);
        pfs::sync_dir(&self.cat.directory)?;
        // Remove the staging link before caching the published object's proof:
        // unlink changes the shared inode's ctime. The hash-named object stays
        // recoverable as an orphan until catalog registration.
        std::fs::remove_file(staging)?;
        pfs::sync_dir(&self.cat.directory)?;
        self.fault(Stage::Unlinked);
        let receipt = CatalogRow {
            sha256: sha.clone(),
            bytes: size,
            records: facts.records,
            content_digest: facts.content_digest.clone(),
            prepared: now,
            sealed: None,
            phase: Phase::Prepared,
        };
        self.cat.check(&receipt, deadline)?;
        budget(deadline)?;
        self.register(&sha, size, &facts, now)?;
        Ok(receipt)
    }

    fn register(&self, sha: &str, size: i64, facts: &Facts, now: f64) -> Result<()> {
        let inserted = self.cat.db.execute(
            "INSERT INTO segments VALUES(?1,?2,?3,?4,?5,NULL,'prepared')",
            rusqlite::params![sha, size, facts.records, facts.content_digest, now],
        )?;
        if inserted != 1 {
            return Err(reject("segment_catalog_changed"));
        }
        self.fault(Stage::Cataloged);
        Ok(())
    }

    fn backup_into(&self, source: &Db, output: &mut Db, deadline: Option<&Deadline>) -> Result<()> {
        let backup = Backup::new(source, output)?;
        let mut busy = 0_u32;
        loop {
            budget(deadline)?;
            match backup.step(BACKUP_PAGES)? {
                StepResult::Done => return Ok(()),
                StepResult::More => {}
                _ => {
                    busy += 1;
                    if busy > MAX_BUSY_RETRIES {
                        return Err(CasesError::Store(StoreError::Busy));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            self.fault(Stage::BackupStep);
            budget(deadline)?;
        }
    }

    /// Python `seal`: atomically relocate only the exact verified snapshot's
    /// source rows. New arrivals remain in the active archive. A stale or changed
    /// source, unsafe file, missing marker, failed commit or mismatched part
    /// preserves all source rows. Replays of a committed seal never remove later
    /// data.
    pub fn seal<Q: HotQueue + ?Sized>(
        &mut self,
        queue: &mut Q,
        archive_path: &Path,
        sha: &str,
        now: f64,
        deadline: Option<&Deadline>,
    ) -> Result<SealOutcome> {
        let deadline = deadline.cloned().or_else(|| self.cat.deadline.clone());
        let deadline = deadline.as_ref();
        budget(deadline)?;
        if !now.is_finite() || now < 0.0 {
            return Err(reject("invalid_timestamp"));
        }
        let archive_path = absolute(archive_path)?;
        let _lock = self.lock()?;
        let row = self
            .cat
            .rows(&format!("SELECT * FROM segments WHERE sha256='{}'", if sql::is_hex(sha, 64) { sha } else { "" }))?
            .into_iter()
            .next()
            .ok_or(reject("unknown_segment"))?;
        let sig = self.cat.check(&row, deadline)?;
        self.fault(Stage::SealChecked);
        if row.phase == Phase::Sealed {
            return Ok(SealOutcome {
                status: "already_sealed",
                records: row.records,
                sha256: row.sha256,
                evidence_deleted: false,
            });
        }
        let db = queue.db_mut();
        if !db.is_autocommit() {
            return Err(reject("segment_transaction_active"));
        }
        let part = self.part_path(sha)?;
        let paths = [db.path().as_path().to_path_buf(), archive_path, self.cat.path.clone(), part];
        let mut infos = Vec::with_capacity(4);
        for p in &paths {
            infos.push(private_meta(p, false, "segment_permissions")?);
        }
        let inodes: BTreeSet<(u64, u64)> = infos.iter().map(|m| (m.dev(), m.ino())).collect();
        let devices: BTreeSet<u64> = infos.iter().map(MetadataExt::dev).collect();
        if inodes.len() != 4 || devices.len() != 1 {
            return Err(reject("segment_location"));
        }
        let verified = sig.0;
        let part_path = paths[3].clone();
        let part_unchanged = move || -> Result<()> {
            let info = private_meta(&part_path, false, "segment_permissions")?;
            if sql::signature(&info) != verified {
                return Err(reject("segment_changed"));
            }
            Ok(())
        };
        part_unchanged()?;
        let hook = |stage: Stage| self.fault(stage);
        deadline::with_bounds(db, deadline, |db| {
            let mut attached: Vec<&'static str> = Vec::new();
            let result = seal_attached(db, &paths, &infos, &row, now, deadline, &part_unchanged, &hook, &mut attached);
            if !db.is_autocommit() {
                let _ = db.execute_batch("ROLLBACK");
            }
            let mut detach_error = None;
            for alias in attached.iter().rev() {
                if let Err(e) = db.detach(alias) {
                    detach_error.get_or_insert(e);
                }
            }
            let outcome = result?;
            if let Some(e) = detach_error {
                return Err(e.into());
            }
            Ok(outcome)
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_attached(
    db: &mut Db,
    paths: &[PathBuf; 4],
    infos: &[std::fs::Metadata],
    row: &CatalogRow,
    now: f64,
    deadline: Option<&Deadline>,
    part_unchanged: &dyn Fn() -> Result<()>,
    hook: &dyn Fn(Stage),
    attached: &mut Vec<&'static str>,
) -> Result<SealOutcome> {
    let opts =
        OpenOptions { journal_mode: JournalMode::Preserve, create: Create::Never, ..OpenOptions::python_shared() };
    let [_, cold, catalog, part] = paths;
    for (alias, path) in [("segment_cold", cold), ("segment_catalog", catalog), ("segment_part", part)] {
        db.attach(&DbPath::new(path)?, alias, &opts).map_err(|e| store_check_code(e, "segment_permissions"))?;
        attached.push(alias);
    }
    for name in ["main", "segment_cold", "segment_catalog", "segment_part"] {
        let mode: String = db.query_row(&format!("PRAGMA {name}.journal_mode"), [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(reject("segment_journal"));
        }
        db.execute_batch(&format!("PRAGMA {name}.synchronous=FULL"))?;
    }
    budget(deadline)?;
    db.execute_batch("BEGIN IMMEDIATE")?;
    let current = sql::query_rows(
        db,
        "SELECT * FROM segment_catalog.segments WHERE sha256=?1",
        [&row.sha256],
        1,
        "segment_catalog_changed",
    )?;
    let current = current.first().map(CatalogRow::parse).transpose()?;
    if current.as_ref() != Some(row) {
        return Err(reject("segment_catalog_changed"));
    }
    // The immutable object was fully hash/record-verified before this
    // transaction. Compare every retained column directly in SQLite instead of
    // re-parsing JSON while writers wait.
    let differences = COLUMNS
        .iter()
        .map(|c| format!("c.{c} COLLATE BINARY IS NOT p.{c} OR typeof(c.{c})!=typeof(p.{c})"))
        .collect::<Vec<_>>()
        .join(" OR ");
    hook(Stage::SealBeforeDifferences);
    let changed = sql::query_one(
        db,
        &format!(
            "SELECT 1 FROM segment_part.events p LEFT JOIN segment_cold.events c ON c.id=p.id WHERE c.id IS NULL OR {differences} LIMIT 1"
        ),
        [],
    )?;
    if changed.is_some() {
        return Err(reject("segment_source_changed"));
    }
    let marker = sql::query_one(
        db,
        "SELECT 1 FROM segment_part.events p LEFT JOIN main.archived_events h ON h.id=p.id WHERE h.id IS NULL OR h.body_digest IS NOT p.body_digest LIMIT 1",
        [],
    )?;
    if marker.is_some() {
        return Err(reject("segment_marker_changed"));
    }
    let copied = sql::query_i64(db, "SELECT count(*) FROM segment_part.events", [])?;
    if copied != row.records {
        return Err(reject("segment_record_count"));
    }
    let markers =
        db.execute("DELETE FROM main.archived_events WHERE id IN (SELECT id FROM segment_part.events)", [])?;
    hook(Stage::SealBeforeDeleteCold);
    let records = db.execute("DELETE FROM segment_cold.events WHERE id IN (SELECT id FROM segment_part.events)", [])?;
    if i64::try_from(markers).ok() != Some(copied) || i64::try_from(records).ok() != Some(copied) {
        return Err(reject("segment_record_count"));
    }
    hook(Stage::SealBeforeCatalogUpdate);
    // A successful statement may still change no row. Verify the new catalog
    // entry before committing the corresponding removal from both sources.
    db.execute(
        "UPDATE segment_catalog.segments SET phase='sealed',sealed=?1 WHERE sha256=?2 AND phase='prepared'",
        rusqlite::params![now, row.sha256],
    )?;
    let sealed = sql::query_one(db, "SELECT * FROM segment_catalog.segments WHERE sha256=?1", [&row.sha256])?;
    let expected = CatalogRow { phase: Phase::Sealed, sealed: Some(now), ..row.clone() };
    if sealed.as_ref().map(CatalogRow::parse).transpose()? != Some(expected) {
        return Err(reject("segment_catalog_changed"));
    }
    part_unchanged()?;
    for (path, info) in paths.iter().zip(infos.iter()).take(3) {
        let current = private_meta(path, false, "segment_permissions")?;
        if (current.dev(), current.ino()) != (info.dev(), info.ino()) {
            return Err(reject("segment_changed"));
        }
    }
    budget(deadline)?;
    db.execute_batch("COMMIT")?;
    Ok(SealOutcome { status: "sealed", records: copied, sha256: row.sha256.clone(), evidence_deleted: false })
}

fn staged_name(name: &str) -> bool {
    let core = name.strip_suffix(".sqlite-journal").or_else(|| name.strip_suffix(".sqlite"));
    core.and_then(|c| c.strip_prefix(".prepare-"))
        .is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
}

fn staging_suffix() -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    id.get(..8).unwrap_or("00000000").to_owned()
}

/// A [`crate::CaseSource`] over one sealed part (Python `archive_query.PartQueue`).
pub struct PartQueue {
    db: Db,
}

impl PartQueue {
    /// Wrap a verified part connection.
    pub fn new(db: Db) -> Self {
        PartQueue { db }
    }
}

impl crate::cases::CaseSource for PartQueue {
    fn conn(&self) -> &rusqlite::Connection {
        &self.db
    }
    fn is_archive(&self) -> bool {
        true
    }
    fn get(&self, event_id: &str) -> Result<Case> {
        crate::retention::archived_case(&self.db, event_id)
    }
}

/// Values for map projections of archived records.
pub fn record_map(row: &SqlRow) -> Result<Map> {
    sql::row_to_map(row)
}

#[cfg(test)]
mod writer_lock_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn writer_lock_drop_unlocks_even_with_duplicate_fd() {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let store = SegmentStore::open(&d.path().join("parts")).unwrap();
        let lock = store.lock().unwrap();
        // Contention still fails immediately while the lock is held.
        assert_eq!(store.lock().err().unwrap().code(), "lock_busy");
        // Duplicate FD shares the same open file description, matching a pre-exec forked child.
        let inherited = lock.file.try_clone().unwrap();
        drop(lock);
        // Explicit `flock(LOCK_UN)` in `Drop` releases the lock even before `inherited` closes.
        let again = store.lock().unwrap();
        drop(again);
        drop(inherited);
    }
}
