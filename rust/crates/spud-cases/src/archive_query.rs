//! Read a coherent active archive and its immutable parts without attaching
//! them (`archive_query.py`).
//!
//! The active archive read transaction prevents a seal from committing until
//! its catalog snapshot is read. Part connections are query-only with bounded
//! SQLite caches. No read path creates, repairs, rotates or deletes a database.

use crate::cases::CaseSource;
use crate::deadline::budget;
use crate::error::Result;
use crate::queue::ReadOnlyQueue;
use crate::segments::{PartQueue, SegmentReader, read_connection};
use crate::sql;

/// Python `archive_query.sources`: run `f` over the queue plus every sealed part
/// (oldest seal first), inside one read snapshot of the active archive. Without
/// `archive` or a segment directory, `f` sees only the queue.
pub fn with_sources<T>(
    queue: &ReadOnlyQueue,
    archive: bool,
    f: impl FnOnce(&[&dyn CaseSource]) -> Result<T>,
) -> Result<T> {
    let directory = queue.segment_directory();
    if !archive || !sql::lexists(directory) {
        return f(&[queue as &dyn CaseSource]);
    }
    let deadline = CaseSource::deadline(queue);
    budget(deadline)?;
    let conn = queue.db();
    let own_transaction = conn.is_autocommit();
    if own_transaction {
        conn.execute_batch("BEGIN")?;
    }
    let result = (|| -> Result<T> {
        // Establish the active archive snapshot before the catalog snapshot.
        let _ = sql::query_one(conn, "SELECT id FROM events LIMIT 1", [])?;
        let reader = SegmentReader::open(directory, Some(queue.segment_cache().clone()), deadline.cloned())?;
        let mut parts = Vec::new();
        for row in reader.sealed(false)? {
            reader.check(&row)?;
            parts.push(PartQueue::new(read_connection(&reader.part_path(&row.sha256)?, deadline)?));
        }
        let mut stores: Vec<&dyn CaseSource> = Vec::with_capacity(parts.len() + 1);
        stores.push(queue);
        stores.extend(parts.iter().map(|p| p as &dyn CaseSource));
        let value = f(&stores)?;
        drop(stores);
        drop(parts);
        reader.close()?;
        Ok(value)
    })();
    if own_transaction {
        let _ = conn.execute_batch("ROLLBACK");
    }
    result
}
