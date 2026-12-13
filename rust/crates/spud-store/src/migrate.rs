//! Forward-only migrations recorded in a `schema_version` table.
//!
//! Each migration's SQL sha256 is recorded; editing an applied migration is
//! detected (`migration_mismatch`). All pending migrations run in one
//! `BEGIN IMMEDIATE` transaction, so a failure leaves the database unchanged.
//! `PRAGMA user_version` mirrors the latest version.
//!
//! **Never run this on a database Python still opens** (OD-47, RUST-AND-REA-
//! PROGRAM.md 3.6.3): Python's schema verifiers reject unknown tables (for
//! example `ledger_history.schema`). For Python-shared databases, verify the
//! schema read-only instead.

use crate::db::Db;
use crate::error::StoreError;
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

/// Name of the bookkeeping table.
pub const SCHEMA_TABLE: &str = "schema_version";

const CREATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS schema_version(\
    version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at REAL NOT NULL)";

/// One embedded migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Migration {
    /// 1, 2, 3, … (contiguous).
    pub version: u32,
    /// Short name (`[a-z0-9_]{1,64}`).
    pub name: &'static str,
    /// SQL batch.
    pub sql: &'static str,
}

impl Migration {
    /// sha256 of the SQL text (recorded at apply time).
    pub fn sha256(&self) -> String {
        hex::encode(Sha256::digest(self.sql.as_bytes()))
    }
}

/// Validate a migration list: versions `1..=N` in order, well-formed names.
pub fn validate(migrations: &[Migration]) -> Result<(), StoreError> {
    for (i, m) in migrations.iter().enumerate() {
        let expected = u32::try_from(i).ok().and_then(|i| i.checked_add(1)).ok_or(StoreError::Migration("migration_list"))?;
        if m.version != expected
            || m.name.is_empty()
            || m.name.len() > 64
            || !m.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || m.sql.trim().is_empty()
        {
            return Err(StoreError::Migration("migration_list"));
        }
    }
    Ok(())
}

/// Current recorded version (0 if the table does not exist).
pub fn current_version(conn: &Connection) -> Result<u32, StoreError> {
    let exists: Option<i64> = conn
        .query_row("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='schema_version'", [], |r| r.get(0))
        .optional()?;
    if exists.is_none() {
        return Ok(0);
    }
    let v: Option<i64> = conn.query_row("SELECT max(version) FROM schema_version", [], |r| r.get(0))?;
    u32::try_from(v.unwrap_or(0)).map_err(|_| StoreError::Migration("migration_history"))
}

/// Apply pending migrations. Returns the versions applied (empty if up to date).
pub fn migrate(db: &mut Db, migrations: &[Migration], now_secs: f64) -> Result<Vec<u32>, StoreError> {
    if db.is_read_only() {
        return Err(StoreError::ReadOnly);
    }
    validate(migrations)?;
    if !now_secs.is_finite() || now_secs < 0.0 {
        return Err(StoreError::Migration("migration_time"));
    }
    let tx = db.immediate()?;
    tx.execute_batch(CREATE_TABLE)?;
    let applied: Vec<(i64, String, String)> = {
        let mut stmt = tx.prepare("SELECT version, name, sha256 FROM schema_version ORDER BY version")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect::<Result<_, _>>()?
    };
    if applied.len() > migrations.len() {
        return Err(StoreError::SchemaTooNew);
    }
    for (i, (version, name, sha)) in applied.iter().enumerate() {
        let m = migrations.get(i).ok_or(StoreError::SchemaTooNew)?;
        if *version != i64::from(m.version) || name != m.name || *sha != m.sha256() {
            return Err(StoreError::Migration("migration_mismatch"));
        }
    }
    let mut done = Vec::new();
    for m in migrations.iter().skip(applied.len()) {
        tx.execute_batch(m.sql)?;
        tx.execute(
            "INSERT INTO schema_version(version, name, sha256, applied_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![m.version, m.name, m.sha256(), now_secs],
        )?;
        done.push(m.version);
    }
    if let Some(last) = migrations.last() {
        // Only when it differs: SQLite writes the header page even for the same value, so an
        // up-to-date database could not be opened on a full disk.
        let mirrored: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if mirrored != i64::from(last.version) {
            tx.pragma_update(None, "user_version", last.version)?;
        }
    }
    tx.commit()?;
    Ok(done)
}
