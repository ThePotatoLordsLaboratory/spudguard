//! Continuous audit history across a mutable tail and immutable prefix objects
//! (port of `ledger_history.py`, sha256 `72e605e3…6302`).
//!
//! The prefix catalog and recorded chain head live in `ledger.sqlite`. Sealing
//! adds a catalog row and removes exactly its verified tail prefix in one SQLite
//! transaction, after the object is durable. No age deletion, background worker,
//! network access or automatic rollover exists here.
//!
//! On-disk schema is byte-compatible with Python: the same `entries`,
//! `ledger_head` and `ledger_parts` DDL text, and the same exact-schema check
//! (any extra table, index, view or trigger is refused before it can run).

use crate::error::{CoreError, CoreResult, reject};
use crate::fsutil::{self, Deadline, FileSignature};
use spud_proto::digest::{ledger_entry_hash, ledger_entry_hash_stored, sha256_hex};
use spud_proto::strict::{self, Limits, ParseErrorKind};
use spud_proto::{Sha256Hex, Value};
use spud_store::rusqlite::types::{Value as SqlValue, ValueRef};
use spud_store::rusqlite::{Connection, OptionalExtension, Row};
use spud_store::{DbPath, OpenOptions};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

/// Mutable tail bound (`MAX_LEDGER_BYTES`).
pub const MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;
/// Largest canonical body (`MAX_BODY_BYTES`).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Largest sealed prefix object (`MAX_PART_BYTES`).
pub const MAX_PART_BYTES: u64 = 16 * 1024 * 1024;
/// Most records in one prefix (`MAX_PART_RECORDS`).
pub const MAX_PART_RECORDS: i64 = 8192;
/// Most sealed prefixes (`MAX_PARTS`).
pub const MAX_PARTS: usize = 128;
/// Total prefix bytes (`MAX_STORE_BYTES`).
pub const MAX_STORE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Soft size of a newly prepared prefix (`SOFT_PART_BYTES`).
pub const SOFT_PART_BYTES: u64 = 8 * 1024 * 1024;
/// Largest kind label in bytes.
pub const MAX_KIND_BYTES: usize = 256;
/// `entries` column names, in order.
pub const COLUMNS: [&str; 5] = ["seq", "kind", "body", "previous", "hash"];
/// Exact Python DDL for prefix objects.
pub const ENTRIES_SQL: &str =
    "CREATE TABLE entries (seq INTEGER PRIMARY KEY, kind TEXT, body TEXT, previous TEXT, hash TEXT)";
/// Exact Python DDL for the recorded head.
pub const HEAD_SQL: &str =
    "CREATE TABLE ledger_head(id INTEGER PRIMARY KEY CHECK(id=1),seq INTEGER NOT NULL,hash TEXT NOT NULL)";
/// Exact Python DDL for the prefix catalog (whitespace is significant only after normalization).
pub const PARTS_SQL: &str = "CREATE TABLE ledger_parts(
 sha256 TEXT PRIMARY KEY, bytes INTEGER NOT NULL, records INTEGER NOT NULL,
 first_seq INTEGER NOT NULL UNIQUE, last_seq INTEGER NOT NULL UNIQUE,
 previous TEXT NOT NULL, final_hash TEXT NOT NULL, sealed_at REAL NOT NULL)";

const SELECT_ENTRIES: &str = "SELECT seq,kind,body,previous,hash FROM entries ORDER BY seq";

/// Strict-parser budget for stored ledger bodies. Python's json recursion
/// limit is about 1000; Rust caps nesting at `HARD_MAX_DEPTH` (512).
pub(crate) const BODY_LIMITS: Limits = Limits {
    max_bytes: MAX_BODY_BYTES,
    max_depth: strict::HARD_MAX_DEPTH,
    max_string_bytes: MAX_BODY_BYTES,
    max_container_items: MAX_BODY_BYTES,
    max_total_values: MAX_BODY_BYTES,
    allow_floats: true,
};

/// Bounds that Python reads from module constants (tests patch them; Rust
/// passes them explicitly).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryLimits {
    /// `MAX_PARTS`.
    pub max_parts: usize,
    /// `MAX_PART_BYTES`.
    pub max_part_bytes: u64,
    /// `MAX_PART_RECORDS`.
    pub max_part_records: i64,
    /// `MAX_STORE_BYTES`.
    pub max_store_bytes: u64,
    /// `SOFT_PART_BYTES`.
    pub soft_part_bytes: u64,
}

impl Default for HistoryLimits {
    fn default() -> Self {
        HistoryLimits {
            max_parts: MAX_PARTS,
            max_part_bytes: MAX_PART_BYTES,
            max_part_records: MAX_PART_RECORDS,
            max_store_bytes: MAX_STORE_BYTES,
            soft_part_bytes: SOFT_PART_BYTES,
        }
    }
}

/// One `entries` row as stored (seq, kind, body, previous, hash).
pub type EntryRow = [SqlValue; 5];

/// A sealed-prefix fact (`inspect_part` result; a catalog row without `sealed_at`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PartFact {
    /// sha256 of the object file bytes (also its file stem).
    pub sha256: Sha256Hex,
    /// Object size in bytes.
    pub bytes: i64,
    /// Number of records.
    pub records: i64,
    /// First sequence number.
    pub first_seq: i64,
    /// Last sequence number.
    pub last_seq: i64,
    /// Chain hash before the first record.
    pub previous: Sha256Hex,
    /// Hash of the last record.
    pub final_hash: Sha256Hex,
}

/// A `ledger_parts` catalog row.
#[derive(Clone, Debug, PartialEq)]
pub struct PartRow {
    /// The fact.
    pub fact: PartFact,
    /// Seal time (seconds; stored REAL).
    pub sealed_at: f64,
}

/// `verify` result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifySummary {
    /// Last sequence number (0 for an empty chain).
    pub seq: i64,
    /// Chain head hash (zero for an empty chain).
    pub hash: Sha256Hex,
    /// Records held in sealed prefixes.
    pub prefix_records: i64,
    /// Records in the mutable tail.
    pub tail_records: i64,
}

/// Verified-prefix cache: sha → (object signature, expected fact).
pub type PartCache = HashMap<Sha256Hex, (FileSignature, PartFact)>;

/// Python `hash_value`: `[0-9a-f]{64}` or `Rejected('ledger_hash')`.
pub fn hash_value(value: &str) -> CoreResult<Sha256Hex> {
    Sha256Hex::parse(value).or_else(|_| reject("ledger_hash"))
}

fn hash_cell(value: &SqlValue) -> CoreResult<Sha256Hex> {
    match value {
        SqlValue::Text(s) => hash_value(s),
        _ => reject("ledger_hash"),
    }
}

/// Read one column as an owned SQLite value; invalid UTF-8 text is `code`.
pub(crate) fn cell(row: &Row<'_>, idx: usize, code: &'static str) -> CoreResult<SqlValue> {
    match row.get_ref(idx)? {
        ValueRef::Text(b) => match std::str::from_utf8(b) {
            Ok(s) => Ok(SqlValue::Text(s.to_owned())),
            Err(_) => reject(code),
        },
        ValueRef::Null => Ok(SqlValue::Null),
        ValueRef::Integer(i) => Ok(SqlValue::Integer(i)),
        ValueRef::Real(f) => Ok(SqlValue::Real(f)),
        ValueRef::Blob(b) => Ok(SqlValue::Blob(b.to_vec())),
    }
}

pub(crate) fn entry_row(row: &Row<'_>) -> CoreResult<EntryRow> {
    Ok([
        cell(row, 0, "ledger_integrity")?,
        cell(row, 1, "ledger_integrity")?,
        cell(row, 2, "ledger_integrity")?,
        cell(row, 3, "ledger_integrity")?,
        cell(row, 4, "ledger_integrity")?,
    ])
}

/// Python `source_path(db)`: private parent and file, `0 < size <= 64 MiB`.
pub fn source_path(path: &Path) -> CoreResult<()> {
    let parent = path.parent().ok_or(CoreError::NotFound)?;
    fsutil::private(parent, true)?;
    let info = fsutil::private(path, false)?;
    let size = std::os::unix::fs::MetadataExt::size(&info);
    if size == 0 || size > MAX_LEDGER_BYTES {
        return reject("ledger_size");
    }
    Ok(())
}

fn normalize_sql(sql: Option<&str>) -> Option<String> {
    let trimmed = sql?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut in_space = false;
    for c in trimmed.chars() {
        if c.is_whitespace() {
            if !in_space {
                out.push(' ');
            }
            in_space = true;
        } else {
            out.push(c);
            in_space = false;
        }
    }
    Some(out)
}

fn table_names(conn: &Connection) -> CoreResult<BTreeSet<String>> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_schema WHERE type='table'")?;
    let names = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<BTreeSet<_>, _>>()?;
    Ok(names)
}

/// Python `schema(db, part)`: exactly `entries` (+ `ledger_head`, `ledger_parts`
/// and their autoindexes for the main ledger). Triggers, views, indexes and
/// unknown tables are refused (`ledger_schema`) before any statement can fire them.
pub fn schema(conn: &Connection, part: bool) -> CoreResult<BTreeSet<String>> {
    let names = table_names(conn)?;
    let allowed: &[&str] = if part { &["entries"] } else { &["entries", "ledger_head", "ledger_parts"] };
    if !names.contains("entries") || names.iter().any(|n| !allowed.contains(&n.as_str())) {
        return reject("ledger_schema");
    }
    let mut stmt = conn.prepare("PRAGMA table_info(entries)")?;
    let columns = stmt.query_map([], |r| r.get::<_, String>(1))?.collect::<Result<Vec<_>, _>>()?;
    if columns.iter().map(String::as_str).ne(COLUMNS) {
        return reject("ledger_schema");
    }
    let mut expected: BTreeSet<(String, String)> = BTreeSet::new();
    expected.insert(("table".into(), "entries".into()));
    for (name, sql) in [("ledger_head", HEAD_SQL), ("ledger_parts", PARTS_SQL)] {
        if names.contains(name) {
            let actual: Option<String> =
                conn.query_row("SELECT sql FROM sqlite_schema WHERE name=?1", [name], |r| r.get(0))?;
            if normalize_sql(actual.as_deref()) != normalize_sql(Some(sql)) {
                return reject("ledger_schema");
            }
            expected.insert(("table".into(), name.into()));
        }
    }
    if names.contains("ledger_parts") {
        for i in 1..=3 {
            expected.insert(("index".into(), format!("sqlite_autoindex_ledger_parts_{i}")));
        }
    }
    let mut stmt = conn.prepare("SELECT type,name FROM sqlite_schema")?;
    let actual = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    if actual != expected {
        return reject("ledger_schema");
    }
    Ok(names)
}

/// The chain hash of one stored entry, exactly as Python's
/// `digest({'kind':kind,'body':strict_json(raw),'previous':prev})`.
///
/// Registered divergence: a body that Python parses but the Rust strict parser
/// refuses only for a lone-surrogate escape is verified by hashing the stored
/// canonical bytes (RUST-AND-REA-PROGRAM.md 3.6.4). Any other parse failure fails.
pub fn stored_entry_hash(kind: &str, raw: &str, previous: &Sha256Hex) -> Option<Sha256Hex> {
    match strict::parse(raw.as_bytes(), &BODY_LIMITS) {
        Ok(body) => Some(ledger_entry_hash(kind, &body, previous)),
        Err(e) if e.kind == ParseErrorKind::LoneSurrogate => ledger_entry_hash_stored(kind, raw, previous),
        Err(_) => None,
    }
}

/// Python `record(row, seq, previous, deadline)`: one chain step.
pub fn record(row: &EntryRow, seq: i64, previous: &Sha256Hex, deadline: Deadline) -> CoreResult<(i64, Sha256Hex)> {
    deadline.check()?;
    let [current, kind, raw, prev, hashed] = row;
    let (current, kind, raw) = match (current, kind, raw, prev) {
        (SqlValue::Integer(c), SqlValue::Text(k), SqlValue::Text(r), SqlValue::Text(p))
            if Some(*c) == seq.checked_add(1)
                && !k.is_empty()
                && k.len() <= MAX_KIND_BYTES
                && r.len() <= MAX_BODY_BYTES
                && p == previous.as_str() =>
        {
            (*c, k, r)
        }
        _ => return reject("ledger_integrity"),
    };
    let hashed = hash_cell(hashed)?;
    match stored_entry_hash(kind, raw, previous) {
        Some(h) if h == hashed => Ok((current, hashed)),
        _ => reject("ledger_integrity"),
    }
}

fn int_cell(v: &SqlValue) -> Option<i64> {
    match v {
        SqlValue::Integer(i) => Some(*i),
        _ => None,
    }
}

/// Python `catalog(db)`: the validated, contiguous prefix catalog.
pub fn catalog(conn: &Connection, limits: &HistoryLimits) -> CoreResult<Vec<PartRow>> {
    let names = schema(conn, false)?;
    if !names.contains("ledger_parts") {
        return Ok(Vec::new());
    }
    if !names.contains("ledger_head") {
        return reject("ledger_head_missing");
    }
    let sql = format!(
        "SELECT sha256,bytes,records,first_seq,last_seq,previous,final_hash,sealed_at FROM ledger_parts ORDER BY first_seq LIMIT {}",
        limits.max_parts.saturating_add(1).max(129)
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut raw: Vec<[SqlValue; 8]> = Vec::new();
    while let Some(row) = rows.next()? {
        if raw.len() > limits.max_parts {
            return reject("ledger_prefix_capacity");
        }
        let c = |i| cell(row, i, "ledger_catalog_integrity");
        raw.push([c(0)?, c(1)?, c(2)?, c(3)?, c(4)?, c(5)?, c(6)?, c(7)?]);
    }
    if raw.len() > limits.max_parts {
        return reject("ledger_prefix_capacity");
    }
    let mut seq: i64 = 0;
    let mut previous = Sha256Hex::zero();
    let mut total: u64 = 0;
    let mut out = Vec::with_capacity(raw.len());
    for [sha, bytes, records, first, last, prev, fin, sealed] in &raw {
        let sha = hash_cell(sha)?;
        let prev = hash_cell(prev)?;
        let fin = hash_cell(fin)?;
        let (Some(bytes), Some(records), Some(first), Some(last)) =
            (int_cell(bytes), int_cell(records), int_cell(first), int_cell(last))
        else {
            return reject("ledger_catalog_integrity");
        };
        let sealed_at = match sealed {
            SqlValue::Integer(i) => *i as f64,
            SqlValue::Real(f) => *f,
            _ => return reject("ledger_catalog_integrity"),
        };
        let byte_ok = u64::try_from(bytes).is_ok_and(|b| b > 0 && b <= limits.max_part_bytes);
        if !byte_ok
            || !(records > 0 && records <= limits.max_part_records)
            || Some(first) != seq.checked_add(1)
            || Some(last) != seq.checked_add(records)
            || prev != previous
            || !sealed_at.is_finite()
            || sealed_at < 0.0
        {
            return reject("ledger_catalog_integrity");
        }
        seq = last;
        previous = fin.clone();
        total = total.saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        out.push(PartRow {
            fact: PartFact {
                sha256: sha,
                bytes,
                records,
                first_seq: first,
                last_seq: last,
                previous: prev,
                final_hash: fin,
            },
            sealed_at,
        });
    }
    if total > limits.max_store_bytes {
        return reject("ledger_prefix_capacity");
    }
    Ok(out)
}

/// Python `has_prefixes(db, alias)`; aliases are application constants.
pub fn has_prefixes(conn: &Connection, alias: &str) -> CoreResult<bool> {
    if !matches!(alias, "main" | "audit") {
        return reject("ledger_alias");
    }
    let present: Option<i64> = conn
        .query_row(&format!("SELECT 1 FROM {alias}.sqlite_schema WHERE name='ledger_parts'"), [], |r| r.get(0))
        .optional()?;
    if present.is_none() {
        return Ok(false);
    }
    let any: Option<i64> =
        conn.query_row(&format!("SELECT 1 FROM {alias}.ledger_parts LIMIT 1"), [], |r| r.get(0)).optional()?;
    Ok(any.is_some())
}

/// Python `recorded_head(db)`: `None` before migration, else `(seq, hash)`.
pub fn recorded_head(conn: &Connection) -> CoreResult<Option<(i64, Sha256Hex)>> {
    let exists: Option<i64> =
        conn.query_row("SELECT 1 FROM sqlite_schema WHERE name='ledger_head'", [], |r| r.get(0)).optional()?;
    if exists.is_none() {
        return Ok(None);
    }
    let mut stmt = conn.prepare("SELECT id,seq,hash FROM ledger_head LIMIT 2")?;
    let mut rows = stmt.query([])?;
    let mut found: Vec<[SqlValue; 3]> = Vec::new();
    while let Some(row) = rows.next()? {
        found.push([
            cell(row, 0, "ledger_head_integrity")?,
            cell(row, 1, "ledger_head_integrity")?,
            cell(row, 2, "ledger_head_integrity")?,
        ]);
    }
    let [[id, seq, sha]] = found.as_slice() else { return reject("ledger_head_integrity") };
    let (Some(1), Some(seq)) = (int_cell(id), int_cell(seq)) else { return reject("ledger_head_integrity") };
    if seq < 0 {
        return reject("ledger_head_integrity");
    }
    let sha = hash_cell(sha)?;
    if seq == 0 && !sha.is_zero() {
        return reject("ledger_head_integrity");
    }
    Ok(Some((seq, sha)))
}

/// Python `object_path(db, sha)`: `<ledger dir>/ledger-segments/<sha>.sqlite`.
pub fn object_path(ledger_path: &Path, sha: &Sha256Hex) -> CoreResult<PathBuf> {
    source_path(ledger_path)?;
    let parent = ledger_path.parent().ok_or(CoreError::NotFound)?;
    Ok(parent.join("ledger-segments").join(format!("{sha}.sqlite")))
}

/// Python `read_connection(path, deadline)`: private, read-only, bounded.
pub(crate) fn read_connection(path: &Path, deadline: Deadline) -> CoreResult<spud_store::Db> {
    deadline.check()?;
    let parent = path.parent().ok_or(CoreError::NotFound)?;
    fsutil::private(parent, true)?;
    let before = fsutil::private(path, false)?;
    let db_path = DbPath::new(path)?;
    let mut db = spud_store::open_ro(&db_path, &OpenOptions::read_only())?;
    let after = fsutil::private(path, false)?;
    if spud_store::fs::inode_of(&before) != spud_store::fs::inode_of(&after) {
        return reject("segment_changed");
    }
    fsutil::apply_read_deadline(&mut db, deadline)?;
    Ok(db)
}

/// Python `copy_checked(path, None, limit)`: sha256 and size of one private
/// fixed file, with identity checks around the read. Uses
/// `spud_store::fs::read_private_file_bounded`, which refuses inodes open as a
/// database in this process (the POSIX-lock rule).
fn hash_object(path: &Path, limit: u64, deadline: Deadline) -> CoreResult<(Sha256Hex, i64)> {
    deadline.check()?;
    let parent = path.parent().ok_or(CoreError::NotFound)?;
    fsutil::private(parent, true)?;
    let before = FileSignature::of(&fsutil::private(path, false)?);
    if before.size > limit {
        return reject("snapshot_file_limit");
    }
    let bytes = match spud_store::fs::read_private_file_bounded(path, limit, spud_store::fs::ModeRule::OwnerOnly) {
        Ok(b) => b,
        Err(spud_store::StoreError::TooLarge) => return reject("snapshot_file_limit"),
        Err(spud_store::StoreError::Missing) => return Err(CoreError::NotFound),
        Err(e) => return Err(e.into()),
    };
    deadline.check()?;
    let after = FileSignature::of(&fsutil::private(path, false)?);
    if after != before || u64::try_from(bytes.len()).ok() != Some(before.size) {
        return reject("snapshot_file_changed");
    }
    let size = i64::try_from(bytes.len()).or_else(|_| reject("snapshot_file_limit"))?;
    Ok((sha256_hex(&bytes), size))
}

/// Python `inspect_part(path, deadline)`: verify one prefix object end to end.
pub fn inspect_part(path: &Path, limits: &HistoryLimits, deadline: Deadline) -> CoreResult<PartFact> {
    let before = fsutil::signature(path)?;
    let (sha256, bytes) = hash_object(path, limits.max_part_bytes, deadline)?;
    let db = read_connection(path, deadline)?;
    schema(&db, true)?;
    let check: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if check != "ok" {
        return reject("ledger_part_integrity");
    }
    let first: Option<(SqlValue, SqlValue)> = {
        let mut stmt = db.prepare("SELECT seq,previous FROM entries ORDER BY seq LIMIT 1")?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(r) => Some((cell(r, 0, "ledger_part_empty")?, cell(r, 1, "ledger_hash")?)),
            None => None,
        }
    };
    let Some((first_seq, first_prev)) = first else { return reject("ledger_part_empty") };
    let first_seq = match int_cell(&first_seq) {
        Some(s) if s >= 1 => s,
        _ => return reject("ledger_part_empty"),
    };
    let mut seq = first_seq - 1;
    let mut previous = hash_cell(&first_prev)?;
    let initial = previous.clone();
    if seq == 0 && !previous.is_zero() {
        return reject("ledger_integrity");
    }
    let mut count: i64 = 0;
    {
        let mut stmt = db.prepare(SELECT_ENTRIES)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            count += 1;
            if count > limits.max_part_records {
                return reject("ledger_part_record_limit");
            }
            let entry = entry_row(row)?;
            (seq, previous) = record(&entry, seq, &previous, deadline)?;
        }
    }
    if fsutil::signature(path)? != before {
        return reject("ledger_part_changed");
    }
    drop(db);
    Ok(PartFact { sha256, bytes, records: count, first_seq, last_seq: seq, previous: initial, final_hash: previous })
}

/// Python `check_part(db, row, cache, deadline)`.
pub fn check_part(
    ledger_path: &Path,
    row: &PartRow,
    cache: Option<&mut PartCache>,
    limits: &HistoryLimits,
    deadline: Deadline,
) -> CoreResult<()> {
    let path = object_path(ledger_path, &row.fact.sha256)?;
    let before = fsutil::signature(&path)?;
    if let Some(cache) = cache.as_deref()
        && cache.get(&row.fact.sha256).is_some_and(|(sig, fact)| *sig == before && *fact == row.fact)
    {
        return Ok(());
    }
    if inspect_part(&path, limits, deadline)? != row.fact {
        return reject("ledger_part_integrity");
    }
    if fsutil::signature(&path)? != before {
        return reject("ledger_part_changed");
    }
    if let Some(cache) = cache {
        if cache.len() >= MAX_PARTS {
            cache.clear();
        }
        cache.insert(row.fact.sha256.clone(), (before, row.fact.clone()));
    }
    Ok(())
}

/// Python `prefix_anchor(db, cache, deadline)`: `(seq, hash)` after all sealed prefixes.
pub fn prefix_anchor(
    conn: &Connection,
    ledger_path: &Path,
    mut cache: Option<&mut PartCache>,
    limits: &HistoryLimits,
    deadline: Deadline,
) -> CoreResult<(i64, Sha256Hex)> {
    let rows = catalog(conn, limits)?;
    let mut seq = 0;
    let mut previous = Sha256Hex::zero();
    for row in &rows {
        deadline.check()?;
        check_part(ledger_path, row, cache.as_deref_mut(), limits, deadline)?;
        seq = row.fact.last_seq;
        previous = row.fact.final_hash.clone();
    }
    Ok((seq, previous))
}

/// Python `snapshot(db)`: a coherent read transaction (rolled back), unless
/// the caller already holds one.
pub fn snapshot<T>(conn: &Connection, f: impl FnOnce() -> CoreResult<T>) -> CoreResult<T> {
    let owned = conn.is_autocommit();
    if owned {
        conn.execute_batch("BEGIN")?;
    }
    let result = f();
    if owned {
        let rolled = conn.execute_batch("ROLLBACK");
        if result.is_ok() {
            rolled?;
        }
    }
    result
}

/// Python `verify(db, cache, deadline)`: read-only, coherent verification from
/// genesis through every prefix and the tail.
pub fn verify(
    conn: &Connection,
    ledger_path: &Path,
    cache: Option<&mut PartCache>,
    limits: &HistoryLimits,
    deadline: Deadline,
) -> CoreResult<VerifySummary> {
    source_path(ledger_path)?;
    snapshot(conn, || {
        let (mut seq, mut previous) = prefix_anchor(conn, ledger_path, cache, limits, deadline)?;
        let prefix_records = seq;
        {
            let mut stmt = conn.prepare(SELECT_ENTRIES)?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let entry = entry_row(row)?;
                (seq, previous) = record(&entry, seq, &previous, deadline)?;
            }
        }
        let head = recorded_head(conn)?;
        if let Some(head) = &head
            && (head.0 != seq || head.1 != previous)
        {
            return reject("ledger_head_integrity");
        }
        if prefix_records != 0 && head.is_none() {
            return reject("ledger_head_missing");
        }
        deadline.check()?;
        Ok(VerifySummary { seq, hash: previous, prefix_records, tail_records: seq - prefix_records })
    })
}

/// Catalog-only envelope check: validates catalog continuity and the mutable
/// tail/head against its catalog anchor, without opening prefix objects.
/// This does NOT prove the prefix contents; full `verify` is still mandatory.
pub fn verify_envelope(
    conn: &Connection,
    ledger_path: &Path,
    limits: &HistoryLimits,
    deadline: Deadline,
) -> CoreResult<VerifySummary> {
    source_path(ledger_path)?;
    snapshot(conn, || {
        let rows = catalog(conn, limits)?;
        let (mut seq, mut previous) =
            rows.last().map(|r| (r.fact.last_seq, r.fact.final_hash.clone())).unwrap_or((0, Sha256Hex::zero()));
        let prefix_records = seq;
        let mut stmt = conn.prepare(SELECT_ENTRIES)?;
        let mut entries = stmt.query([])?;
        while let Some(row) = entries.next()? {
            (seq, previous) = record(&entry_row(row)?, seq, &previous, deadline)?;
        }
        match recorded_head(conn)? {
            Some((n, hash)) if n == seq && hash == previous => {}
            None if prefix_records == 0 => {}
            None => return reject("ledger_head_missing"),
            _ => return reject("ledger_head_integrity"),
        }
        deadline.check()?;
        Ok(VerifySummary { seq, hash: previous, prefix_records, tail_records: seq - prefix_records })
    })
}

/// Python `initialize(db)`: migrate only the small head record, after
/// verifying the complete legacy log. Never runs inside a caller's transaction.
pub fn initialize(db: &mut spud_store::Db) -> CoreResult<()> {
    if !db.is_autocommit() {
        return reject("ledger_transaction_active");
    }
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("delete") {
        return reject("ledger_requires_delete_journal");
    }
    db.pragma_update(None, "trusted_schema", false)?;
    db.pragma_update(None, "synchronous", "FULL")?;
    schema(db, false)?;
    if recorded_head(db)?.is_some() {
        return Ok(());
    }
    let path = db.path().as_path().to_path_buf();
    let tx = db.immediate()?;
    let result = verify(&tx, &path, None, &HistoryLimits::default(), Deadline::NONE)?;
    if recorded_head(&tx)?.is_none() {
        tx.execute_batch(HEAD_SQL)?;
        tx.execute("INSERT INTO ledger_head VALUES(1,?1,?2)", (result.seq, result.hash.as_str()))?;
    }
    tx.commit()?;
    Ok(())
}

fn as_seq_hash(seq: &SqlValue, hash: &SqlValue) -> Option<(i64, String)> {
    match (seq, hash) {
        (SqlValue::Integer(s), SqlValue::Text(h)) => Some((*s, h.clone())),
        _ => None,
    }
}

/// Python `append(db, kind, body, cache)`: one new chain record.
pub fn append(
    db: &mut spud_store::Db,
    kind: &str,
    body: &Value,
    cache: Option<&mut PartCache>,
    limits: &HistoryLimits,
) -> CoreResult<()> {
    let encoded = spud_proto::canonical::to_string(body);
    if kind.is_empty() || kind.len() > MAX_KIND_BYTES || encoded.len() > MAX_BODY_BYTES {
        return reject("ledger_record_limit");
    }
    // Write only a record that `record` (every later `verify`, and `Ledger::open`) can read
    // back: the stored text must re-parse under `BODY_LIMITS` (depth 512) to the same canonical
    // bytes, so the chain hash computed here is the one verification recomputes. A body nested
    // deeper would be committed and then fail verification of the whole ledger.
    match strict::parse(encoded.as_bytes(), &BODY_LIMITS) {
        Ok(stored) if spud_proto::canonical::to_string(&stored) == encoded => {}
        _ => return reject("ledger_record_limit"),
    }
    if !db.is_autocommit() {
        return reject("ledger_transaction_active");
    }
    let path = db.path().as_path().to_path_buf();
    let tx = db.immediate()?;
    let anchor = prefix_anchor(&tx, &path, cache, limits, Deadline::NONE)?;
    let first: Option<(SqlValue, SqlValue)> = {
        let mut stmt = tx.prepare("SELECT seq,previous FROM entries ORDER BY seq LIMIT 1")?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(r) => Some((cell(r, 0, "ledger_integrity")?, cell(r, 1, "ledger_integrity")?)),
            None => None,
        }
    };
    let last: Option<(SqlValue, SqlValue)> = {
        let mut stmt = tx.prepare("SELECT seq,hash FROM entries ORDER BY seq DESC LIMIT 1")?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(r) => Some((cell(r, 0, "ledger_head_integrity")?, cell(r, 1, "ledger_head_integrity")?)),
            None => None,
        }
    };
    let (seq, previous) = match &last {
        Some((s, h)) => match as_seq_hash(s, h) {
            Some(v) => v,
            None => return reject("ledger_head_integrity"),
        },
        None => (anchor.0, anchor.1.as_str().to_owned()),
    };
    if let Some((s, p)) = &first {
        let expected = (anchor.0.checked_add(1), anchor.1.as_str());
        let ok = matches!((s, p), (SqlValue::Integer(s), SqlValue::Text(p)) if (Some(*s), p.as_str()) == expected);
        if !ok {
            return reject("ledger_integrity");
        }
    }
    let head = recorded_head(&tx)?;
    let head_ok = head.as_ref().is_some_and(|(hs, hh)| *hs == seq && hh.as_str() == previous);
    if !head_ok || seq == i64::MAX {
        return reject("ledger_head_integrity");
    }
    let previous = hash_value(&previous)?;
    let hashed = ledger_entry_hash(kind, body, &previous);
    let next = seq + 1;
    tx.execute(
        "INSERT INTO entries VALUES(?1,?2,?3,?4,?5)",
        (next, kind, encoded.as_str(), previous.as_str(), hashed.as_str()),
    )?;
    tx.execute("UPDATE ledger_head SET seq=?1,hash=?2 WHERE id=1", (next, hashed.as_str()))?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn normalize_sql_matches_python() {
        assert_eq!(normalize_sql(Some("  a \n\t b  ")), Some("a b".to_owned()));
        assert_eq!(normalize_sql(Some("")), None);
        assert_eq!(normalize_sql(None), None);
        assert_eq!(normalize_sql(Some(PARTS_SQL)), normalize_sql(Some(&PARTS_SQL.replace('\n', " "))));
    }

    #[test]
    fn stored_hash_matches_value_hash_for_canonical_bodies() {
        let prev = Sha256Hex::zero();
        let a = stored_entry_hash("k", "{\"value\":1}", &prev).unwrap();
        let b = stored_entry_hash("k", " { \"value\" : 1 } ", &prev).unwrap();
        assert_eq!(a, b);
        // Python-generated vector (spud-proto tests/vectors/digests.json).
        assert_eq!(a.as_str().len(), 64);
        assert!(stored_entry_hash("k", "{bad}", &prev).is_none());
        // Lone surrogate: verified against the stored canonical bytes.
        assert!(stored_entry_hash("k", "\"\\ud800\"", &prev).is_some());
    }

    #[test]
    fn python_vector_ledger_hash() {
        let prev = Sha256Hex::zero();
        let h = stored_entry_hash("test", "{\"value\":1}", &prev).unwrap();
        assert_eq!(h.as_str(), "68a9ef7771d1a870ebcfe22fdeb2ed48309a344b8f55d237ee78a1d1e9e7f2cb");
    }
}
