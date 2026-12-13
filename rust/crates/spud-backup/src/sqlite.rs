//! SQLite helpers. Every database is opened through `spud-store`.

use crate::budget::Budget;
use crate::error::{BackupError, Result, ensure};
use crate::files;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use spud_proto::{Map, Value};
use spud_store::{Db, DbPath, OpenOptions, open_ro, open_rw};
use std::path::Path;
use std::time::Duration;

/// Open an existing database read-only with the deadline installed
/// (Python `archive_segments.read_connection`).
pub(crate) fn open_read(path: &Path, budget: &Budget, deadline_code: &'static str) -> Result<Db> {
    budget.check(deadline_code)?;
    let path = DbPath::new(files::absolute(path)?)?;
    let mut db = open_ro(&path, &OpenOptions::read_only())?;
    budget.install(&mut db)?;
    Ok(db)
}

/// Largest value or row SQLite may produce from an untrusted file. Every record kept here is far
/// smaller; a computed column can ask for a gigabyte from a file of one page.
const MAX_VALUE: i32 = 16 * 1024 * 1024;

/// Open a database file received from an untrusted peer (or copied from
/// one): require a rollback-journal header first (no `-wal`/`-shm` side
/// files), then open read-only.
pub(crate) fn open_untrusted(path: &Path, budget: &Budget, deadline_code: &'static str) -> Result<Db> {
    budget.check(deadline_code)?;
    files::require_rollback_header(path, "sqlite_integrity")?;
    let db = open_read(path, budget, deadline_code)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_VALUE)?;
    Ok(db)
}

/// Open a private copy read-write (only staging copies we own: VACUUM).
pub(crate) fn open_copy_rw(path: &Path, budget: &Budget) -> Result<Db> {
    let path = DbPath::new(files::absolute(path)?)?;
    let opts =
        OpenOptions { create: spud_store::Create::Never, cache_size_kib: Some(256), ..OpenOptions::python_shared() };
    let mut db = open_rw(&path, &opts)?;
    budget.install(&mut db)?;
    Ok(db)
}

/// Create a new database file (backup destination) in a private directory.
pub(crate) fn create_db(path: &Path) -> Result<Db> {
    let path = DbPath::new(files::absolute(path)?)?;
    ensure(!files::lexists(path.as_path())?, "snapshot_member")?;
    let opts = OpenOptions { create: spud_store::Create::IfMissing, ..OpenOptions::python_shared() };
    Ok(open_rw(&path, &opts)?)
}

/// `PRAGMA integrity_check` returns exactly one row, `ok`.
pub(crate) fn integrity_ok(db: &rusqlite::Connection, schema: &str) -> Result<bool> {
    let sql = format!("PRAGMA {schema}.integrity_check");
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut count = 0usize;
    let mut ok = true;
    while let Some(row) = rows.next()? {
        count += 1;
        let value: Option<String> = row.get(0).ok();
        ok &= value.as_deref() == Some("ok");
        if count > 1 {
            return Ok(false);
        }
    }
    Ok(ok && count == 1)
}

/// Column names of `schema.table`, in the order of `SELECT *`. A generated or hidden column is
/// refused: `PRAGMA table_info` would leave it out and name every later value after its neighbor.
pub(crate) fn table_columns(db: &rusqlite::Connection, schema: &str, table: &str) -> Result<Vec<String>> {
    let mut stmt = db.prepare("SELECT name,hidden FROM pragma_table_xinfo(?1,?2)")?;
    let mut rows = stmt.query([table, schema])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        ensure(row.get::<_, i64>(1)? == 0, "snapshot_schema_surface")?;
        out.push(row.get(0)?);
        ensure(out.len() <= 64, "sqlite_schema_limit")?;
    }
    Ok(out)
}

/// Python's view of a SQLite value: TEXT→str, INTEGER→int, REAL→float,
/// NULL→None. BLOBs, invalid UTF-8 and non-finite reals have no canonical
/// form (Python `canonical` raises), so they are `None` here.
pub(crate) fn sql_value(value: ValueRef<'_>) -> Option<Value> {
    match value {
        ValueRef::Null => Some(Value::Null),
        ValueRef::Integer(i) => Some(Value::from(i)),
        ValueRef::Real(f) => Value::from_f64(f),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().map(|s| Value::String(s.to_owned())),
        ValueRef::Blob(_) => None,
    }
}

/// `dict(row)` for a full row (Python `sqlite3.Row`).
pub(crate) fn row_map(row: &rusqlite::Row<'_>, names: &[String], code: &'static str) -> Result<Map> {
    let mut map = Map::new();
    for (i, name) in names.iter().enumerate() {
        let value = sql_value(row.get_ref(i)?).ok_or(BackupError::rejected(code))?;
        ensure(map.insert(name.clone(), value).is_none(), code)?;
    }
    Ok(map)
}

/// Text column or `None` (Python `type(x) is str`).
pub(crate) fn text(row: &rusqlite::Row<'_>, idx: usize) -> Result<Option<String>> {
    Ok(match row.get_ref(idx)? {
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok().map(str::to_owned),
        _ => None,
    })
}

/// Integer column or `None` (Python `type(x) is int`).
pub(crate) fn integer(row: &rusqlite::Row<'_>, idx: usize) -> Result<Option<i64>> {
    Ok(match row.get_ref(idx)? {
        ValueRef::Integer(i) => Some(i),
        _ => None,
    })
}

/// `PRAGMA schema.journal_mode`, lowercased.
pub(crate) fn journal_mode(db: &rusqlite::Connection, schema: &str) -> Result<String> {
    let mode: String = db.query_row(&format!("PRAGMA {schema}.journal_mode"), [], |r| r.get(0))?;
    Ok(mode.to_ascii_lowercase())
}

/// `PRAGMA schema.page_size`.
pub(crate) fn page_size(db: &rusqlite::Connection, schema: &str) -> Result<u64> {
    let size: i64 = db.query_row(&format!("PRAGMA {schema}.page_size"), [], |r| r.get(0))?;
    u64::try_from(size).map_err(|_| BackupError::rejected("sqlite_integrity"))
}

/// Copy `alias` of `source` into a new database file at `destination` with
/// the online backup API (256 pages per step, 10 ms back-off when busy),
/// checking the deadline and that the copy stays within `limit` bytes.
pub(crate) fn backup_alias(
    source: &rusqlite::Connection,
    alias: &str,
    destination: &Path,
    limit: u64,
    limit_code: &'static str,
    budget: &Budget,
    deadline_code: &'static str,
) -> Result<()> {
    use rusqlite::backup::{Backup, StepResult};
    let page = page_size(source, alias)?;
    let mut out = create_db(destination)?;
    {
        let backup = Backup::new_with_names(source, alias, &mut out, "main")?;
        loop {
            budget.check(deadline_code)?;
            let step = backup.step(256)?;
            let progress = backup.progress();
            let total = u64::try_from(progress.pagecount).unwrap_or(u64::MAX);
            ensure(total.saturating_mul(page) <= limit, limit_code)?;
            match step {
                StepResult::Done => break,
                StepResult::More => {}
                StepResult::Busy | StepResult::Locked => std::thread::sleep(Duration::from_millis(10)),
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
    out.close()?;
    std::fs::set_permissions(destination, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(())
}

/// Python `ledger_history.has_prefixes(db, alias)`.
pub(crate) fn has_ledger_prefixes(db: &rusqlite::Connection, alias: &str) -> Result<bool> {
    ensure(matches!(alias, "main" | "audit"), "ledger_alias")?;
    let present: Option<i64> = db
        .query_row(&format!("SELECT 1 FROM {alias}.sqlite_schema WHERE name='ledger_parts' COLLATE NOCASE"), [], |r| {
            r.get(0)
        })
        .map(Some)
        .or_else(none_if_empty)?;
    if present.is_none() {
        return Ok(false);
    }
    let row: Option<i64> = db
        .query_row(&format!("SELECT 1 FROM {alias}.ledger_parts LIMIT 1"), [], |r| r.get(0))
        .map(Some)
        .or_else(none_if_empty)?;
    Ok(row.is_some())
}

/// Map `QueryReturnedNoRows` to `None`.
pub(crate) fn none_if_empty<T>(e: rusqlite::Error) -> std::result::Result<Option<T>, rusqlite::Error> {
    match e {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        other => Err(other),
    }
}

/// Python `re.sub(r'\s+', ' ', s.strip())`.
pub(crate) fn normalize_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut pending_space = false;
    for c in sql.trim().chars() {
        if c.is_whitespace() {
            pending_space = true;
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(c);
        }
    }
    out
}

/// `(type, name, sql)` rows of `sqlite_schema`, bounded.
pub(crate) fn schema_rows(db: &rusqlite::Connection, schema: &str) -> Result<Vec<(String, String, Option<String>)>> {
    let mut stmt = db.prepare(&format!("SELECT type,name,sql FROM {schema}.sqlite_schema"))?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let kind = text(row, 0)?.ok_or(BackupError::rejected("snapshot_schema_surface"))?;
        let name = text(row, 1)?.ok_or(BackupError::rejected("snapshot_schema_surface"))?;
        let sql = text(row, 2)?;
        out.push((kind, name, sql));
        ensure(out.len() <= 4096, "snapshot_schema_surface")?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_matches_python() {
        assert_eq!(normalize_sql("  CREATE TABLE x(\n    a INT,\tb)  "), "CREATE TABLE x( a INT, b)");
        assert_eq!(normalize_sql(""), "");
    }
}
