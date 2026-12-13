//! SQLite row helpers with Python `sqlite3` type semantics, strict JSON helpers,
//! and lstat-only file checks.
//!
//! Python reads rows as `dict(row)`: INTEGER becomes `int`, REAL becomes
//! `float`, TEXT becomes `str` and NULL becomes `None`. Digests over such dicts
//! depend on that mapping (a REAL `1.0` hashes differently from INTEGER `1`), so
//! [`to_value`] preserves it exactly. Rows are also kept as owned SQLite values
//! so they can be re-inserted with identical storage classes.

use crate::error::{CasesError, Result};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, Params, Row};
use spud_proto::strict::Limits;
use spud_proto::{Map, Rejected, Value};
use spud_store::fs::{self as pfs, ModeRule};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// One row as ordered `(column, value)` pairs (owned SQLite values).
pub type SqlRow = Vec<(String, SqlValue)>;

/// Python `sqlite3` value mapping. Blobs and non-finite reals are rejected
/// (Python cannot hash either: `canonical()` raises).
pub fn to_value(v: ValueRef<'_>) -> Result<Value> {
    match v {
        ValueRef::Null => Ok(Value::Null),
        ValueRef::Integer(i) => Ok(Value::from(i)),
        ValueRef::Real(f) => Value::from_f64(f).ok_or(CasesError::rejected("nonfinite_sqlite_real")),
        ValueRef::Text(t) => std::str::from_utf8(t)
            .map(|s| Value::String(s.to_owned()))
            .map_err(|_| CasesError::rejected("invalid_sqlite_text")),
        ValueRef::Blob(_) => Err(CasesError::rejected("unexpected_sqlite_blob")),
    }
}

/// Owned SQLite value to a JSON value (same mapping as [`to_value`]).
pub fn owned_to_value(v: &SqlValue) -> Result<Value> {
    to_value(ValueRef::from(v))
}

/// Read every column of a row as owned SQLite values. Text that is not UTF-8 is refused as a
/// damaged record (as in [`to_value`]), not as a failure of the store.
pub fn read_row(row: &Row<'_>) -> Result<SqlRow> {
    let stmt = row.as_ref();
    let n = stmt.column_count();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let name = stmt.column_name(i)?.to_owned();
        let value = SqlValue::try_from(row.get_ref(i)?).map_err(|_| CasesError::rejected("invalid_sqlite_text"))?;
        out.push((name, value));
    }
    Ok(out)
}

/// Python `dict(row)` (later duplicate column names win, as in Python).
pub fn row_to_map(row: &SqlRow) -> Result<Map> {
    let mut map = Map::new();
    for (name, value) in row {
        map.insert(name.clone(), owned_to_value(value)?);
    }
    Ok(map)
}

/// Look up a column in an owned row.
pub fn column<'a>(row: &'a SqlRow, name: &str) -> Option<&'a SqlValue> {
    row.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

/// Text of a column, if it is TEXT.
pub fn column_text<'a>(row: &'a SqlRow, name: &str) -> Option<&'a str> {
    match column(row, name) {
        Some(SqlValue::Text(s)) => Some(s.as_str()),
        _ => None,
    }
}

/// Numeric value of a column (INTEGER or REAL), as f64.
pub fn column_number(row: &SqlRow, name: &str) -> Option<f64> {
    match column(row, name) {
        Some(SqlValue::Integer(i)) => Some(*i as f64),
        Some(SqlValue::Real(f)) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// Run a query and collect at most `max_rows` rows; more is `limit_code`.
pub fn query_rows<P: Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    max_rows: usize,
    limit_code: &'static str,
) -> Result<Vec<SqlRow>> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        if out.len() >= max_rows {
            return Err(CasesError::rejected(limit_code));
        }
        out.push(read_row(row)?);
    }
    Ok(out)
}

/// Run a query expected to return at most one row.
pub fn query_one<P: Params>(conn: &Connection, sql: &str, params: P) -> Result<Option<SqlRow>> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    match rows.next()? {
        Some(row) => Ok(Some(read_row(row)?)),
        None => Ok(None),
    }
}

/// A single integer from a query (`count(*)`, pragmas).
pub fn query_i64<P: Params>(conn: &Connection, sql: &str, params: P) -> Result<i64> {
    Ok(conn.query_row(sql, params, |r| r.get::<_, i64>(0))?)
}

/// Strict JSON (Python `strict_json`) with explicit limits; errors are rejections.
pub fn strict_json(raw: &str, limits: &Limits) -> Result<Value> {
    Ok(spud_proto::strict::parse(raw.as_bytes(), limits)?)
}

/// Strict limits for one stored event body (`MAX_EVENT_BYTES`).
pub const BODY_LIMITS: Limits = Limits::EVENT;
/// Strict limits for one stored result (48,000 bytes).
pub const RESULT_LIMITS: Limits = Limits::with_max_bytes(48_000);
/// Strict limits for archived notification metadata.
pub const NOTIFICATION_LIMITS: Limits = Limits::with_max_bytes(1024 * 1024);

/// `digest(value) == stored` (Python `digest(x) != row['body_digest']` checks).
pub fn digest_matches(value: &Value, stored: Option<&str>) -> bool {
    stored.is_some_and(|s| spud_proto::digest::digest_value(value).as_str() == s)
}

/// Python `os.path.lexists`: true if anything (even a dangling symlink) exists.
pub fn lexists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// File identity and change signature: `(dev, ino, size, mtime_ns, ctime_ns)`.
pub type FileSignature = (u64, u64, u64, i128, i128);

/// The change signature of lstat metadata.
pub fn signature(meta: &Metadata) -> FileSignature {
    let mtime = i128::from(meta.mtime()).saturating_mul(1_000_000_000).saturating_add(i128::from(meta.mtime_nsec()));
    let ctime = i128::from(meta.ctime()).saturating_mul(1_000_000_000).saturating_add(i128::from(meta.ctime_nsec()));
    (meta.dev(), meta.ino(), meta.size(), mtime, ctime)
}

/// Python `archive_segments.private(path)` (lstat only, never opens): a regular
/// file (or directory) owned by this user with no group/other bits. Unlike the
/// spud-store helpers it does not require a single link, because a crash between
/// publication (`link`) and staging removal legitimately leaves two names.
/// A missing path is `db_missing` (Python `FileNotFoundError`); anything else
/// unsafe is `code`.
pub fn private_meta(path: &Path, directory: bool, code: &'static str) -> Result<Metadata> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CasesError::Store(spud_store::StoreError::Missing));
        }
        Err(e) => return Err(e.into()),
    };
    let kind_ok = if directory { meta.is_dir() } else { meta.is_file() };
    if meta.file_type().is_symlink() || !kind_ok || meta.uid() != pfs::current_uid() || meta.mode() & 0o077 != 0 {
        return Err(CasesError::rejected(code));
    }
    Ok(meta)
}

/// Map a spud-store file-check error to a Python rejection code, keeping
/// missing files and I/O errors as storage errors (Python `OSError`).
pub fn store_check_code(e: spud_store::StoreError, code: &'static str) -> CasesError {
    use spud_store::StoreError as S;
    match e {
        S::Missing | S::Io(_) | S::OpenDbInode | S::Sqlite(_) | S::Busy => CasesError::Store(e),
        S::PathChanged => CasesError::rejected("segment_changed"),
        S::TooLarge => CasesError::rejected("segment_size_limit"),
        _ => CasesError::rejected(code),
    }
}

/// lstat a private directory (spud-store rules), mapping failures to `code`.
pub fn private_dir(path: &Path, code: &'static str) -> Result<Metadata> {
    pfs::check_private_dir(path).map_err(|e| store_check_code(e, code))
}

/// lstat a private file with spud-store rules (single link), mapping failures to `code`.
pub fn private_file_strict(path: &Path, code: &'static str) -> Result<Metadata> {
    pfs::check_private_file(path, ModeRule::OwnerOnly).map_err(|e| store_check_code(e, code))
}

/// Python `str[:limit]` (code points).
pub fn truncate_chars(s: &str, limit: usize) -> String {
    match s.char_indices().nth(limit) {
        Some((idx, _)) => s.get(..idx).unwrap_or(s).to_owned(),
        None => s.to_owned(),
    }
}

/// Characters that hide text or change how the text around them reads: the C0 and C1
/// controls and DEL, and the Unicode format characters and separators used for that
/// (direction marks, embeddings, overrides and isolates; zero-width space and joiners; the
/// byte-order mark; invisible operators; line and paragraph separators; interlinear
/// annotation marks; tag characters).
pub fn is_hiding_char(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}' | '\u{E0020}'..='\u{E007F}')
}

/// [`truncate_chars`] for display: each character [`is_hiding_char`] finds, other than a
/// line break or a tab, becomes U+FFFD, so text from a watched machine reads on screen as it
/// is stored. The stored text is not changed.
pub fn display_chars(s: &str, limit: usize) -> String {
    s.chars().take(limit).map(|c| if is_hiding_char(c) && c != '\n' && c != '\t' { '\u{FFFD}' } else { c }).collect()
}

/// Lowercase-hex of exactly `len` characters.
pub fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `evt-[0-9a-f]{64}`.
pub fn is_event_id(s: &str) -> bool {
    s.strip_prefix("evt-").is_some_and(|rest| is_hex(rest, 64))
}

/// Python `canonical(x)` text for a value.
pub fn canonical(v: &Value) -> String {
    spud_proto::canonical::to_string(v)
}

/// A JSON number as f64 when it is a Python `int`/`float` (not bool).
pub fn number(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Number(n)) => n.to_f64_lossy(),
        _ => None,
    }
}

/// Convenience: build a rejection.
pub fn reject(code: &'static str) -> CasesError {
    CasesError::Rejected(Rejected::new(code))
}
