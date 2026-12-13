//! Queue access: the read-only case reader ([`ReadOnlyQueue`], Python
//! `cases.ReadOnlyQueue`) and the [`HotQueue`] trait through which retention and
//! archive sealing reach spud-core's read-write work queue.
//!
//! Python's `ReadOnlyQueue.__init__` opened and closed a raw descriptor on the
//! queue file before connecting, which drops every POSIX lock this process
//! holds on it. Here the file is checked with lstat only and opened by
//! `spud_store::open_ro` (query-only, never creates, identity re-checked).

use crate::cases::{Case, CaseSource, MAX_EVENT_BYTES, parse_result, validate_id};
use crate::deadline::Deadline;
use crate::error::{CasesError, Result};
use crate::segments::{SegmentReader, SharedCache};
use crate::sql::{self, reject};
use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use spud_store::{Db, DbPath, OpenOptions, StoreError, open_ro};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Name of the segment directory next to a queue or archive file.
pub const SEGMENT_DIRECTORY: &str = "archive-segments";

/// Read-write access to the hot work queue (spud-core's `WorkQueue`).
///
/// The connection must be the queue's own (`main` = `queue.sqlite`) with a
/// DELETE journal (Python-shared profile), because retention and sealing run one
/// atomic transaction across attached databases.
pub trait HotQueue {
    /// The queue's read-write connection.
    fn db_mut(&mut self) -> &mut Db;
    /// Configured `max_events` (Python `WorkQueue.max_events`).
    fn max_events(&self) -> i64;
    /// Python `WorkQueue.count(name, amount)`, run on the queue connection inside
    /// the caller's open transaction.
    fn count(&mut self, name: &str, amount: i64) -> Result<()> {
        self.db_mut().execute(
            "INSERT INTO counters VALUES (?1,?2) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
            rusqlite::params![name, amount],
        )?;
        Ok(())
    }
}

/// A minimal [`HotQueue`] over an already opened queue database.
#[derive(Debug)]
pub struct QueueDb {
    /// The queue connection.
    pub db: Db,
    /// Configured `max_events`.
    pub max_events: i64,
}

impl HotQueue for QueueDb {
    fn db_mut(&mut self) -> &mut Db {
        &mut self.db
    }
    fn max_events(&self) -> i64 {
        self.max_events
    }
}

/// Read-only view of a queue or cold archive file.
pub struct ReadOnlyQueue {
    db: Db,
    archive: bool,
    segment_directory: PathBuf,
    cache: SharedCache,
    deadline: Option<Deadline>,
}

impl std::fmt::Debug for ReadOnlyQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyQueue").field("db", &self.db).field("archive", &self.archive).finish()
    }
}

fn open_code(e: StoreError) -> CasesError {
    match e {
        StoreError::ParentDirectory => reject("queue_directory_permissions"),
        StoreError::NotRegular | StoreError::WrongOwner | StoreError::BadMode | StoreError::HardLinked => {
            reject("queue_file_permissions")
        }
        StoreError::PathChanged => reject("queue_file_changed"),
        other => CasesError::Store(other),
    }
}

impl ReadOnlyQueue {
    /// Open an existing queue (or, with `archive`, a cold archive) read-only.
    /// Never creates anything.
    pub fn open(path: &Path, archive: bool) -> Result<Self> {
        let path = std::path::absolute(path)?;
        let db_path = DbPath::new(&path)?;
        let db = open_ro(&db_path, &OpenOptions::read_only()).map_err(open_code)?;
        Ok(Self::from_db(db, archive))
    }

    /// Wrap an already opened connection (its directory locates the segments).
    pub fn from_db(db: Db, archive: bool) -> Self {
        let segment_directory = db.path().parent().join(SEGMENT_DIRECTORY);
        ReadOnlyQueue { db, archive, segment_directory, cache: SharedCache::default(), deadline: None }
    }

    /// The connection.
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// True if this reads a cold archive.
    pub fn archive(&self) -> bool {
        self.archive
    }

    /// The segment directory (`<dir>/archive-segments`).
    pub fn segment_directory(&self) -> &Path {
        &self.segment_directory
    }

    /// Verified-part cache shared with segment readers.
    pub fn segment_cache(&self) -> &SharedCache {
        &self.cache
    }

    /// Set the query budget for segment reads.
    pub fn set_deadline(&mut self, deadline: Option<Deadline>) {
        self.deadline = deadline;
    }

    /// Python `ReadOnlyQueue.sealed_digests`: `{event_id: body_digest}` for ids in sealed parts.
    pub fn sealed_digests(&self, ids: &[String]) -> Result<BTreeMap<String, String>> {
        if !sql::lexists(&self.segment_directory) {
            return Ok(BTreeMap::new());
        }
        let reader = SegmentReader::open(&self.segment_directory, Some(self.cache.clone()), self.deadline.clone())?;
        reader.find_digests(ids)
    }

    /// Python `ReadOnlyQueue.get`.
    pub fn get(&self, event_id: &str) -> Result<Case> {
        validate_id(event_id)?;
        if self.archive {
            match crate::retention::archived_case(&self.db, event_id) {
                Err(CasesError::Rejected(r))
                    if r.code() == "unknown_archived_event" && sql::lexists(&self.segment_directory) => {}
                other => return other,
            }
            let reader = SegmentReader::open(&self.segment_directory, Some(self.cache.clone()), self.deadline.clone())?;
            return reader.lookup(event_id)?.ok_or(reject("unknown_archived_event"));
        }
        hot_get(&self.db, event_id)
    }
}

/// Python `WorkQueue.get`/`ReadOnlyQueue.get` for the hot table: digest-verified.
pub fn hot_get(conn: &Connection, event_id: &str) -> Result<Case> {
    let row =
        sql::query_one(conn, "SELECT body,body_digest,state,attempts,result FROM events WHERE id=?1", [event_id])?
            .ok_or(reject("unknown_event"))?;
    let body = match sql::column(&row, "body") {
        Some(SqlValue::Text(s)) if s.len() as i64 <= MAX_EVENT_BYTES => s,
        _ => return Err(reject("event_size_limit")),
    };
    let event = sql::strict_json(body, &sql::BODY_LIMITS)?;
    if !sql::digest_matches(&event, sql::column_text(&row, "body_digest")) {
        return Err(reject("queue_evidence_integrity"));
    }
    let state = sql::owned_to_value(sql::column(&row, "state").unwrap_or(&SqlValue::Null))?;
    let attempts = sql::owned_to_value(sql::column(&row, "attempts").unwrap_or(&SqlValue::Null))?;
    let result = parse_result(sql::column(&row, "result").unwrap_or(&SqlValue::Null))?;
    Ok(Case { event, state, attempts, result, archived_at: None, archive_record: None })
}

impl CaseSource for ReadOnlyQueue {
    fn conn(&self) -> &Connection {
        &self.db
    }
    fn is_archive(&self) -> bool {
        self.archive
    }
    fn has_segments(&self) -> bool {
        self.archive && sql::lexists(&self.segment_directory)
    }
    fn get(&self, event_id: &str) -> Result<Case> {
        ReadOnlyQueue::get(self, event_id)
    }
    fn sealed_digests(&self, ids: &[String]) -> Option<Result<BTreeMap<String, String>>> {
        Some(ReadOnlyQueue::sealed_digests(self, ids))
    }
    fn deadline(&self) -> Option<&Deadline> {
        self.deadline.as_ref()
    }
}
