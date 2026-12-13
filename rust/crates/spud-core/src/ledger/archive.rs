//! Explicit, single-writer prefix preparation and sealing (Python
//! `ledger_history.LedgerArchive`), plus the registered-stage protocol it uses
//! (Python `archive_backup.staging`, sha256 of `archive_backup.py` recorded in
//! the crate report). Never invoked implicitly.
//!
//! Crash safety (all ported from Python, with process-exit tests):
//! - a prefix object is built in a registered stage directory, verified, then
//!   published under its own sha256 name without replacing anything;
//! - an orphan object left by a crash after publication is re-verified and
//!   adopted by the next `prepare`;
//! - sealing deletes exactly the verified tail prefix and inserts the catalog
//!   row in one SQLite transaction, re-checking the object's identity
//!   before and after.
//!
//! Deviation from Python, recorded: publication uses `renameat2(RENAME_NOREPLACE)`
//! (falling back to `link` like Python where unsupported) instead of
//! `link` + stage cleanup, so the published object never has two links (spud-store's
//! bounded reader refuses hard-linked files). The explicit `fsync` of the
//! temporary object is covered by SQLite's `synchronous=FULL` commit; the
//! object is never opened with a raw descriptor while it could be a live database.

use super::Ledger;
use super::history::{
    self, ENTRIES_SQL, EntryRow, HistoryLimits, PartCache, PartFact, entry_row, inspect_part, read_connection, record,
};
use crate::error::{CoreError, CoreResult, reject};
use crate::fsutil::{self, Deadline, FileLock};
use spud_proto::types::Timestamp;
use spud_proto::{Sha256Hex, canonical};
use spud_store::rusqlite::types::Value as SqlValue;
use spud_store::rusqlite::{Connection, OptionalExtension, TransactionBehavior, params_from_iter};
use spud_store::{Create, DbPath, OpenOptions};
use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

/// Default records kept in the mutable tail by `prepare` (Python `keep_tail=128`).
pub const DEFAULT_KEEP_TAIL: i64 = 128;
/// Largest `keep_tail`.
pub const MAX_KEEP_TAIL: i64 = 1_000_000;

/// Seal result status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealStatus {
    /// The prefix was cataloged and its tail rows removed.
    Sealed,
    /// The identical prefix was already cataloged; nothing changed.
    AlreadySealed,
}

impl SealStatus {
    /// Python status string.
    pub fn as_str(self) -> &'static str {
        match self {
            SealStatus::Sealed => "sealed",
            SealStatus::AlreadySealed => "already_sealed",
        }
    }
}

/// Python `{'status':…, 'records':…, 'evidence_deleted': False}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealOutcome {
    /// Status.
    pub status: SealStatus,
    /// Records in the prefix.
    pub records: i64,
    /// Always false: sealing moves evidence into an immutable object, never deletes it.
    pub evidence_deleted: bool,
}

/// Test-only crash/mutation injection points (process-exit tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FaultPoint {
    /// After the staged `prefix.sqlite` was inspected, before publication.
    PreparedInspected,
    /// Right after the object was published under its sha256 name.
    Published,
    /// In `seal`, right after `match_prefix` succeeded.
    SealAfterMatch,
    /// In `seal`, after the catalog insert and tail delete, before COMMIT.
    SealBeforeCommit,
}

type FaultHook = fn(FaultPoint, &Path);

/// Prefix preparation and sealing for one `ledger.sqlite`.
#[derive(Debug)]
pub struct LedgerArchive {
    ledger_path: PathBuf,
    directory: PathBuf,
    limits: HistoryLimits,
    fault: Option<FaultHook>,
}

enum Step {
    Done(Option<PartFact>),
    Built { temporary: PathBuf, known_bytes: u64 },
}

fn parts_table_exists(conn: &Connection) -> CoreResult<bool> {
    let row: Option<i64> =
        conn.query_row("SELECT 1 FROM sqlite_schema WHERE name='ledger_parts'", [], |r| r.get(0)).optional()?;
    Ok(row.is_some())
}

/// Python `len(str(v).encode())` for one stored cell.
fn py_str_len(v: &SqlValue) -> u64 {
    let n = match v {
        SqlValue::Null => 4,
        SqlValue::Integer(i) => i.to_string().len(),
        SqlValue::Real(f) => canonical::python_float_repr(*f).len(),
        SqlValue::Text(s) => s.len(),
        SqlValue::Blob(b) => b.len().saturating_add(3),
    };
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl LedgerArchive {
    /// Python `LedgerArchive(ledger, deadline)`: requires the canonical
    /// `ledger.sqlite` name, creates the private `ledger-segments` directory on
    /// the same filesystem, verifies the chain and adds the catalog table.
    pub fn open(ledger: &mut Ledger, deadline: Deadline) -> CoreResult<LedgerArchive> {
        ledger.with_maintenance_room(|ledger| Self::open_with_room(ledger, deadline))
    }

    fn open_with_room(ledger: &mut Ledger, deadline: Deadline) -> CoreResult<LedgerArchive> {
        deadline.check()?;
        let path = ledger.path().to_path_buf();
        history::source_path(&path)?;
        if path.file_name().map(|n| n.as_bytes()) != Some(b"ledger.sqlite".as_slice()) {
            return reject("ledger_archive_name");
        }
        let parent = path.parent().ok_or(CoreError::NotFound)?;
        let directory = parent.join("ledger-segments");
        match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let dir_meta = fsutil::private(&directory, true)?;
        if dir_meta.dev() != std::fs::symlink_metadata(&path)?.dev() {
            return reject("ledger_archive_filesystem");
        }
        let limits = HistoryLimits::default();
        let (db, cache) = ledger.parts_mut();
        fsutil::bounded_writer(db, deadline, |conn| {
            if parts_table_exists(conn)? {
                history::verify(conn, &path, Some(cache), &limits, deadline)?;
            } else {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                history::verify(&tx, &path, Some(cache), &limits, deadline)?;
                if !parts_table_exists(&tx)? {
                    tx.execute_batch(history::PARTS_SQL)?;
                }
                deadline.check()?;
                tx.commit()?;
            }
            Ok(())
        })?;
        Ok(LedgerArchive { ledger_path: path, directory, limits, fault: None })
    }

    /// The `ledger-segments` directory.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    #[cfg(test)]
    pub(crate) fn set_limits(&mut self, limits: HistoryLimits) {
        self.limits = limits;
    }

    #[cfg(test)]
    pub(crate) fn set_fault(&mut self, hook: Option<FaultHook>) {
        self.fault = hook;
    }

    fn fault(&self, point: FaultPoint, path: &Path) {
        if let Some(hook) = self.fault {
            hook(point, path);
        }
    }

    fn same_ledger(&self, ledger: &Ledger) -> CoreResult<()> {
        if ledger.path() != self.ledger_path { reject("ledger_archive_mismatch") } else { Ok(()) }
    }

    /// Python `LedgerArchive.lock()`: the archive's single-writer `flock`.
    fn lock(&self) -> CoreResult<FileLock> {
        FileLock::acquire(&self.directory.join("writer.lock"), "ledger_archive_busy")
    }

    fn object(&self, sha: &Sha256Hex) -> PathBuf {
        self.directory.join(format!("{sha}.sqlite"))
    }

    /// Python `match_prefix(fact, deadline)`: the object holds exactly the
    /// tail's leading rows, byte for byte, at the current boundary.
    fn match_prefix(
        &self,
        conn: &Connection,
        cache: Option<&mut PartCache>,
        fact: &PartFact,
        deadline: Deadline,
    ) -> CoreResult<()> {
        let (seq, previous) = history::prefix_anchor(conn, &self.ledger_path, cache, &self.limits, deadline)?;
        if Some(fact.first_seq) != seq.checked_add(1) || fact.previous != previous {
            return reject("ledger_prefix_boundary");
        }
        let part = read_connection(&self.object(&fact.sha256), deadline)?;
        let mut part_stmt = part.prepare("SELECT seq,kind,body,previous,hash FROM entries ORDER BY seq")?;
        let mut part_rows = part_stmt.query([])?;
        let mut stmt = conn.prepare("SELECT seq,kind,body,previous,hash FROM entries WHERE seq<=?1 ORDER BY seq")?;
        let mut rows = stmt.query([fact.last_seq])?;
        let mut count: i64 = 0;
        while let Some(row) = rows.next()? {
            deadline.check()?;
            let current = entry_row(row)?;
            let Some(expected) = part_rows.next()? else { return reject("ledger_prefix_source_mismatch") };
            if current != entry_row(expected)? {
                return reject("ledger_prefix_source_mismatch");
            }
            count += 1;
        }
        if count != fact.records || part_rows.next()?.is_some() {
            return reject("ledger_prefix_source_mismatch");
        }
        Ok(())
    }

    /// Python `prepare(max_records, keep_tail, deadline)`: build, verify and
    /// publish the next prefix object without touching the source, or adopt a
    /// single verified orphan left by an interrupted earlier run. Returns
    /// `None` when the tail reserve leaves nothing to archive.
    pub fn prepare(
        &self,
        ledger: &mut Ledger,
        max_records: i64,
        keep_tail: i64,
        deadline: Deadline,
    ) -> CoreResult<Option<PartFact>> {
        if !(1..=self.limits.max_part_records).contains(&max_records) || !(0..=MAX_KEEP_TAIL).contains(&keep_tail) {
            return reject("ledger_prepare_options");
        }
        self.same_ledger(ledger)?;
        let (db, cache) = ledger.parts_mut();
        if !db.is_autocommit() {
            return reject("ledger_transaction_active");
        }
        let _lock = self.lock()?;
        let limits = self.limits;
        fsutil::bounded_writer(db, deadline, |conn| {
            staging(&self.directory, "backup", |stage| {
                let conn: &Connection = conn;
                let step = history::snapshot(conn, || {
                    let known = history::catalog(conn, &limits)?;
                    let anchor = history::prefix_anchor(conn, &self.ledger_path, Some(&mut *cache), &limits, deadline)?;
                    let names: BTreeSet<&Sha256Hex> = known.iter().map(|r| &r.fact.sha256).collect();
                    let mut orphans: Vec<(PathBuf, Sha256Hex)> = Vec::new();
                    for entry in std::fs::read_dir(&self.directory)? {
                        let entry = entry?;
                        let name = entry.file_name();
                        let bytes = name.as_bytes();
                        if !bytes.ends_with(b".sqlite") || bytes == b".snapshot-stages.sqlite" {
                            continue;
                        }
                        let stem =
                            if bytes == b".sqlite" { bytes } else { bytes.strip_suffix(b".sqlite").unwrap_or(bytes) };
                        let stem = std::str::from_utf8(stem).or_else(|_| reject("ledger_hash"))?;
                        let sha = history::hash_value(stem)?;
                        if !names.contains(&sha) {
                            orphans.push((entry.path(), sha));
                        }
                    }
                    if orphans.len() > 1 {
                        return reject("ledger_orphan_limit");
                    }
                    if let Some((path, stem)) = orphans.into_iter().next() {
                        let fact = inspect_part(&path, &limits, deadline)?;
                        if fact.sha256 != stem {
                            return reject("ledger_part_integrity");
                        }
                        self.match_prefix(conn, Some(&mut *cache), &fact, deadline)?;
                        return Ok(Step::Done(Some(fact)));
                    }
                    if known.len() >= limits.max_parts {
                        return reject("ledger_prefix_capacity");
                    }
                    let count: i64 = conn.query_row("SELECT count(*) FROM entries", [], |r| r.get(0))?;
                    let limit = max_records.min(count.saturating_sub(keep_tail).max(0));
                    if limit == 0 {
                        return Ok(Step::Done(None));
                    }
                    let temporary = stage.join("prefix.sqlite");
                    self.build_object(conn, &temporary, limit, anchor, &limits, deadline)?;
                    let known_bytes = known
                        .iter()
                        .map(|r| u64::try_from(r.fact.bytes).unwrap_or(u64::MAX))
                        .fold(0u64, u64::saturating_add);
                    Ok(Step::Built { temporary, known_bytes })
                })?;
                let (temporary, known_bytes) = match step {
                    Step::Done(result) => return Ok(result),
                    Step::Built { temporary, known_bytes } => (temporary, known_bytes),
                };
                let fact = inspect_part(&temporary, &limits, deadline)?;
                self.fault(FaultPoint::PreparedInspected, &temporary);
                if known_bytes.saturating_add(u64::try_from(fact.bytes).unwrap_or(u64::MAX)) > limits.max_store_bytes {
                    return reject("ledger_prefix_capacity");
                }
                let target = self.object(&fact.sha256);
                publish_noreplace(&temporary, &target)?;
                self.fault(FaultPoint::Published, &target);
                fsutil::sync_directory(&self.directory)?;
                Ok(Some(fact))
            })
        })
    }

    /// Copy the first `limit` verified tail rows into a fresh object database.
    fn build_object(
        &self,
        conn: &Connection,
        temporary: &Path,
        limit: i64,
        anchor: (i64, Sha256Hex),
        limits: &HistoryLimits,
        deadline: Deadline,
    ) -> CoreResult<()> {
        let opts = OpenOptions { create: Create::IfMissing, create_parent_dirs: false, ..OpenOptions::python_shared() };
        let mut out = spud_store::open_rw(&DbPath::new(temporary)?, &opts)?;
        let page: i64 = out.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let pages = i64::try_from(limits.max_part_bytes / u64::try_from(page.max(1)).unwrap_or(1)).unwrap_or(i64::MAX);
        out.pragma_update(None, "max_page_count", pages)?;
        out.execute_batch(ENTRIES_SQL)?;
        let (mut seq, mut previous) = anchor;
        let mut size: u64 = 0;
        {
            let tx = out.transaction()?;
            let mut stmt = conn.prepare("SELECT seq,kind,body,previous,hash FROM entries ORDER BY seq LIMIT ?1")?;
            let mut rows = stmt.query([limit])?;
            while let Some(row) = rows.next()? {
                let entry: EntryRow = entry_row(row)?;
                let addition = entry.iter().map(py_str_len).fold(0u64, u64::saturating_add);
                if size > 0 && size.saturating_add(addition) > limits.soft_part_bytes {
                    break;
                }
                (seq, previous) = record(&entry, seq, &previous, deadline)?;
                size = size.saturating_add(addition);
                tx.execute("INSERT INTO entries VALUES(?1,?2,?3,?4,?5)", params_from_iter(entry.iter()))?;
            }
            drop(rows);
            drop(stmt);
            tx.commit()?;
        }
        out.close()?;
        Ok(())
    }

    /// Python `seal(sha, deadline)`: catalog a published object and remove
    /// exactly its rows from the tail, atomically. Idempotent.
    pub fn seal(&self, ledger: &mut Ledger, sha: &str, now: Timestamp, deadline: Deadline) -> CoreResult<SealOutcome> {
        ledger.with_maintenance_room(|ledger| self.seal_with_room(ledger, sha, now, deadline))
    }

    fn seal_with_room(
        &self,
        ledger: &mut Ledger,
        sha: &str,
        now: Timestamp,
        deadline: Deadline,
    ) -> CoreResult<SealOutcome> {
        let sha = history::hash_value(sha)?;
        self.same_ledger(ledger)?;
        let (db, cache) = ledger.parts_mut();
        if !db.is_autocommit() {
            return reject("ledger_transaction_active");
        }
        let _lock = self.lock()?;
        let limits = self.limits;
        fsutil::bounded_writer(db, deadline, |conn| {
            let path = self.object(&sha);
            let identity = fsutil::signature(&path)?;
            let fact = inspect_part(&path, &limits, deadline)?;
            if fact.sha256 != sha {
                return reject("ledger_part_integrity");
            }
            // Make an adopted orphan's directory entry durable before removing
            // any source row: a prior process may have died after publication.
            fsutil::sync_directory(&self.directory)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            history::verify(&tx, &self.ledger_path, Some(&mut *cache), &limits, deadline)?;
            let known = history::catalog(&tx, &limits)?;
            if let Some(prior) = known.iter().find(|r| r.fact.sha256 == sha) {
                if prior.fact != fact {
                    return reject("ledger_part_integrity");
                }
                tx.commit()?;
                return Ok(SealOutcome {
                    status: SealStatus::AlreadySealed,
                    records: fact.records,
                    evidence_deleted: false,
                });
            }
            let total =
                known.iter().map(|r| u64::try_from(r.fact.bytes).unwrap_or(u64::MAX)).fold(0u64, u64::saturating_add);
            if known.len() >= limits.max_parts
                || total.saturating_add(u64::try_from(fact.bytes).unwrap_or(u64::MAX)) > limits.max_store_bytes
            {
                return reject("ledger_prefix_capacity");
            }
            self.match_prefix(&tx, Some(&mut *cache), &fact, deadline)?;
            self.fault(FaultPoint::SealAfterMatch, &path);
            if fsutil::signature(&path)? != identity {
                return reject("ledger_part_changed");
            }
            // The rows go first, in this one transaction: in a full ledger the pages they free are
            // the ones the catalog row needs.
            let removed = tx.execute("DELETE FROM entries WHERE seq<=?1", [fact.last_seq])?;
            if i64::try_from(removed).ok() != Some(fact.records) {
                return reject("ledger_prefix_source_mismatch");
            }
            tx.execute(
                "INSERT INTO ledger_parts VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                (
                    fact.sha256.as_str(),
                    fact.bytes,
                    fact.records,
                    fact.first_seq,
                    fact.last_seq,
                    fact.previous.as_str(),
                    fact.final_hash.as_str(),
                    now.as_f64(),
                ),
            )?;
            if fsutil::signature(&path)? != identity {
                return reject("ledger_part_changed");
            }
            deadline.check()?;
            self.fault(FaultPoint::SealBeforeCommit, &path);
            tx.commit()?;
            Ok(SealOutcome { status: SealStatus::Sealed, records: fact.records, evidence_deleted: false })
        })
    }
}

/// Publish `from` as `to` without ever replacing an existing name.
fn publish_noreplace(from: &Path, to: &Path) -> CoreResult<()> {
    use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
    match renameat2(AT_FDCWD, from, AT_FDCWD, to, RenameFlags::RENAME_NOREPLACE) {
        Ok(()) => Ok(()),
        Err(nix::errno::Errno::EINVAL | nix::errno::Errno::ENOSYS) => {
            // Python's method: a hard link (never follows, never replaces);
            // the stage cleanup removes the temporary name.
            std::fs::hard_link(from, to)?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

const STAGES_SQL: &str = "CREATE TABLE stages(name TEXT PRIMARY KEY,device INTEGER NOT NULL,inode INTEGER NOT NULL)";
const STAGE_REGISTRY_BYTES: u64 = 1024 * 1024;
const MAX_STAGES: usize = 128;

fn valid_stage_name(name: &str) -> bool {
    let rest = name.strip_prefix(".backup-v2-").or_else(|| name.strip_prefix(".restore-v2-"));
    rest.is_some_and(|r| r.len() == 8 && r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
}

fn remove_stage(path: &Path, dev: u64, ino: u64) -> CoreResult<()> {
    let info = match std::fs::symlink_metadata(path) {
        Ok(i) => i,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    fsutil::private(path, true)?;
    if (info.dev(), info.ino()) != (dev, ino) {
        return reject("snapshot_stage_identity_changed");
    }
    // std's remove_dir_all is symlink-race safe on Linux (openat/unlinkat).
    std::fs::remove_dir_all(path)?;
    Ok(())
}

/// Python `archive_backup.staging(parent, kind)`: recover only registered
/// temporary directories whose recorded inode matches (an exclusive `flock`
/// proves no sibling operation is active), then register a fresh private stage
/// for `f` and remove it afterwards. Unregistered directories are never touched.
pub(crate) fn staging<T>(parent: &Path, kind: &'static str, f: impl FnOnce(&Path) -> CoreResult<T>) -> CoreResult<T> {
    if !matches!(kind, "backup" | "restore") {
        return reject("snapshot_stage_kind");
    }
    fsutil::private(parent, true)?;
    let lock = FileLock::acquire(&parent.join(".snapshot-stage.lock"), "snapshot_stage_busy")?;
    let registry_path = DbPath::new(parent.join(".snapshot-stages.sqlite"))?;
    let opts = OpenOptions {
        max_bytes: Some(STAGE_REGISTRY_BYTES),
        create: Create::IfMissing,
        create_parent_dirs: false,
        ..OpenOptions::python_shared()
    };
    let registry = spud_store::open_rw(&registry_path, &opts)?;
    registry.execute_batch(&STAGES_SQL.replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS "))?;
    {
        let mut stmt = registry.prepare("SELECT type,name,sql FROM sqlite_schema")?;
        let actual = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))?
            .collect::<Result<BTreeSet<_>, _>>()?;
        let expected: BTreeSet<(String, String, Option<String>)> = [
            ("table".to_owned(), "stages".to_owned(), Some(STAGES_SQL.to_owned())),
            ("index".to_owned(), "sqlite_autoindex_stages_1".to_owned(), None),
        ]
        .into_iter()
        .collect();
        if actual != expected {
            return reject("snapshot_stage_registry_schema");
        }
    }
    let rows: Vec<(String, u64, u64)> = {
        let mut stmt = registry.prepare("SELECT name,device,inode FROM stages LIMIT 129")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            if out.len() >= MAX_STAGES {
                return reject("snapshot_stage_registry_limit");
            }
            let name = history::cell(row, 0, "snapshot_stage_registry_record")?;
            let dev = history::cell(row, 1, "snapshot_stage_registry_record")?;
            let ino = history::cell(row, 2, "snapshot_stage_registry_record")?;
            match (name, dev, ino) {
                (SqlValue::Text(name), SqlValue::Integer(dev), SqlValue::Integer(ino))
                    if valid_stage_name(&name) && dev >= 0 && ino >= 0 =>
                {
                    out.push((name, dev.unsigned_abs(), ino.unsigned_abs()));
                }
                _ => return reject("snapshot_stage_registry_record"),
            }
        }
        out
    };
    for (name, dev, ino) in rows {
        remove_stage(&parent.join(&name), dev, ino)?;
        registry.execute("DELETE FROM stages WHERE name=?1", [&name])?;
    }
    fsutil::sync_directory(parent)?;
    let mut created: Option<(PathBuf, String, u64, u64)> = None;
    for _ in 0..64 {
        let name = format!(".{kind}-v2-{}", fsutil::random_name(8)?);
        let stage = parent.join(&name);
        match std::fs::DirBuilder::new().mode(0o700).create(&stage) {
            Ok(()) => {
                let info = fsutil::private(&stage, true)?;
                created = Some((stage, name, info.dev(), info.ino()));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let Some((stage, name, dev, ino)) = created else { return reject("snapshot_stage_create") };
    let (Ok(dev_i), Ok(ino_i)) = (i64::try_from(dev), i64::try_from(ino)) else {
        let _ = remove_stage(&stage, dev, ino);
        return reject("snapshot_stage_registry_record");
    };
    if let Err(e) = registry.execute("INSERT INTO stages VALUES(?1,?2,?3)", (&name, dev_i, ino_i)) {
        let _ = remove_stage(&stage, dev, ino);
        return Err(e.into());
    }
    fsutil::sync_directory(parent)?;
    let result = f(&stage);
    let cleanup = (|| -> CoreResult<()> {
        remove_stage(&stage, dev, ino)?;
        registry.execute("DELETE FROM stages WHERE name=?1", [&name])?;
        fsutil::sync_directory(parent)
    })();
    let closed = registry.close().map_err(CoreError::from);
    drop(lock);
    let value = result?;
    cleanup?;
    closed?;
    Ok(value)
}
