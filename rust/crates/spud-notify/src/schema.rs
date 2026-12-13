//! Outbox schema: the exact Python DDL (`notifications.initialize`,
//! `notification_batches.initialize`).
//!
//! The queue database is **shared with Python** during the transition, so this
//! is *not* a `spud_store::migrate` migration (no `schema_version` table may be
//! added). Instead, the same idempotent `CREATE TABLE IF NOT EXISTS` and
//! `ALTER TABLE … ADD COLUMN` statements Python runs are issued with the same
//! text, so `sqlite_schema.sql` is byte-identical whichever side creates the
//! tables first (SQLite stores the text from the table name onwards).
//!
//! Ported from `notifications.py` (sha256 `8c871c72…a68815c`) and
//! `notification_batches.py` (sha256 `1f046691…65010383`).

use crate::error::Result;
use rusqlite::Connection;

/// `notifications.initialize` executescript body (whitespace is load-bearing).
pub const NOTIFICATIONS_DDL: &str = "
      CREATE TABLE IF NOT EXISTS notifications(
        event_id TEXT PRIMARY KEY, severity TEXT NOT NULL, state TEXT NOT NULL,
        created REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt REAL NOT NULL, attempted REAL, lease_token TEXT, lease_until REAL,
        published REAL, last_error TEXT);
      CREATE TABLE IF NOT EXISTS notification_counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS notification_attempts(
        seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL,attempted REAL NOT NULL);
    ";

/// `notifications.initialize` column upgrade.
pub const ADD_TEST_EVENT: &str = "ALTER TABLE notifications ADD COLUMN test_event INTEGER NOT NULL DEFAULT 0";

/// `notification_batches.initialize` column upgrade.
pub const ADD_BATCH_ID: &str = "ALTER TABLE notifications ADD COLUMN batch_id TEXT";

/// `notification_batches.initialize` table (whitespace is load-bearing).
pub const BATCHES_DDL: &str = "CREATE TABLE IF NOT EXISTS notification_batches(
        id TEXT PRIMARY KEY, created REAL NOT NULL, lease_until REAL NOT NULL,
        state TEXT NOT NULL, members TEXT NOT NULL, published REAL)";

pub(crate) fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    // `table` is always one of our constant names; PRAGMA cannot take a parameter.
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Python `notifications.initialize(db)`: outbox, counters and attempt log,
/// plus the `test_event` column.
pub fn initialize_notifications(conn: &Connection) -> Result<()> {
    conn.execute_batch(NOTIFICATIONS_DDL)?;
    if !has_column(conn, "notifications", "test_event")? {
        conn.execute(ADD_TEST_EVENT, [])?;
    }
    Ok(())
}

/// Python `notification_batches.initialize(db)`: everything in
/// [`initialize_notifications`] plus `batch_id` and `notification_batches`.
/// Idempotent; safe to call before every claim (Python does).
pub fn initialize(conn: &Connection) -> Result<()> {
    initialize_notifications(conn)?;
    if !has_column(conn, "notifications", "batch_id")? {
        conn.execute(ADD_BATCH_ID, [])?;
    }
    conn.execute(BATCHES_DDL, [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddl_is_idempotent_and_matches_python_stored_sql() {
        let conn = Connection::open_in_memory().unwrap();
        initialize(&conn).unwrap();
        initialize(&conn).unwrap();
        let sql: String =
            conn.query_row("SELECT sql FROM sqlite_schema WHERE name='notifications'", [], |r| r.get(0)).unwrap();
        // SQLite keeps the text from the table name on; the two ALTERs append columns.
        assert!(sql.starts_with("CREATE TABLE notifications(\n        event_id TEXT PRIMARY KEY,"));
        assert!(
            sql.ends_with("published REAL, last_error TEXT, test_event INTEGER NOT NULL DEFAULT 0, batch_id TEXT)")
        );
        let batches: String = conn
            .query_row("SELECT sql FROM sqlite_schema WHERE name='notification_batches'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            batches,
            "CREATE TABLE notification_batches(\n        id TEXT PRIMARY KEY, created REAL NOT NULL, \
             lease_until REAL NOT NULL,\n        state TEXT NOT NULL, members TEXT NOT NULL, published REAL)"
        );
    }
}
