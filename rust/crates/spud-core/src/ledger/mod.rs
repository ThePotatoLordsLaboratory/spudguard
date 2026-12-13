//! Hash-chained, append-only audit ledger (the `Ledger` part of `defense.py`,
//! sha256 `f96297ac…5cc38`) with sealed prefix history (`ledger_history.py`).
//!
//! "Local append-only application interface, NOT root-resistant or OS-isolated."
//! Anyone who can write `ledger.sqlite` can rewrite and re-hash it; the chain
//! detects accidental corruption, truncation and partial tampering, and the
//! sealed prefixes plus the recorded head make silent sequence reuse visible.
//!
//! The database is shared with Python during the transition, so it is opened
//! with the `python_shared` profile (DELETE journal) and never migrated: the
//! schema is exactly Python's (`entries`, `ledger_head`, `ledger_parts`).

pub mod archive;
pub mod history;

#[cfg(test)]
mod tests;

pub use archive::{LedgerArchive, SealOutcome, SealStatus};
pub use history::{HistoryLimits, PartCache, PartFact, PartRow, VerifySummary};

use crate::error::{CoreError, CoreResult, reject};
use crate::fsutil::Deadline;
use spud_proto::Value;
use spud_store::rusqlite::Connection;
use spud_store::{Create, Db, DbPath, OpenOptions, StoreError};
use std::path::Path;
use std::time::Duration;

/// Where audit records go. Other crates define their own narrow trait and
/// `spudd` adapts; this is spud-core's own sink interface.
pub trait LedgerSink {
    /// Append one record (`Ledger.add`).
    fn append(&mut self, kind: &str, body: &Value) -> CoreResult<()>;
}

/// The audit ledger (`defense.Ledger`).
pub struct Ledger {
    db: Db,
    cache: PartCache,
    limits: HistoryLimits,
    /// The mutable-tail bound, [`history::MAX_LEDGER_BYTES`] (tests lower it: filling that is slow).
    tail_bytes: u64,
}

impl std::fmt::Debug for Ledger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ledger").field("db", &self.db).finish()
    }
}

/// Open options for the shared ledger database: Python `sqlite3.connect`
/// defaults (5 s busy timeout), DELETE journal, synchronous FULL, foreign keys
/// off, `max_page_count` for the 64 MiB mutable-tail bound (records stop
/// [`MAINTENANCE_RESERVE_BYTES`] short of it, see [`Ledger::open`]).
fn ledger_options() -> OpenOptions {
    OpenOptions {
        busy_timeout: Duration::from_secs(5),
        max_bytes: Some(history::MAX_LEDGER_BYTES),
        create: Create::IfMissing,
        create_parent_dirs: true,
        ..OpenOptions::python_shared()
    }
}

/// The end of the 64 MiB tail that records may not use: adding the catalog table and sealing a prefix
/// are what make room again, and they need a few pages themselves.
const MAINTENANCE_RESERVE_BYTES: u64 = 256 * 1024;

/// Set the connection's page limit to `bytes`. Never below the pages already in use (SQLite then
/// keeps that count), and not stored in the file.
fn limit_pages(db: &Connection, bytes: u64) -> CoreResult<()> {
    let page: i64 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let page = u64::try_from(page).unwrap_or(0).max(1);
    db.pragma_update(None, "max_page_count", i64::try_from(bytes / page).unwrap_or(i64::MAX))?;
    Ok(())
}

fn map_open_error(e: StoreError, code: &'static str) -> CoreError {
    match e {
        StoreError::WrongOwner | StoreError::BadMode | StoreError::NotRegular | StoreError::HardLinked => {
            CoreError::Rejected(spud_proto::Rejected::new(code))
        }
        other => CoreError::Store(other),
    }
}

impl Ledger {
    /// Python `Ledger(path)`: create (0600, `O_EXCL`) or open, initialize the
    /// recorded head after verifying the legacy chain, then verify everything.
    /// `path` must be absolute.
    pub fn open(path: &Path) -> CoreResult<Ledger> {
        let db_path = DbPath::new(path)?;
        let db =
            spud_store::open_rw(&db_path, &ledger_options()).map_err(|e| map_open_error(e, "ledger_permissions"))?;
        let mut ledger = Ledger {
            db,
            cache: PartCache::new(),
            limits: HistoryLimits::default(),
            tail_bytes: history::MAX_LEDGER_BYTES,
        };
        ledger
            .db
            .execute_batch("CREATE TABLE IF NOT EXISTS entries (seq INTEGER PRIMARY KEY, kind TEXT, body TEXT, previous TEXT, hash TEXT)")?;
        history::initialize(&mut ledger.db)?;
        let path = ledger.db.path().as_path().to_path_buf();
        history::verify(&ledger.db, &path, Some(&mut ledger.cache), &ledger.limits, Deadline::NONE)?;
        ledger.limit_records()?;
        Ok(ledger)
    }

    /// A read-only verifier (Python `Ledger.__new__` plus a `mode=ro`
    /// connection): never initializes, migrates or writes.
    pub fn open_read_only(path: &Path) -> CoreResult<Ledger> {
        let db_path = DbPath::new(path)?;
        let db = spud_store::open_ro(&db_path, &OpenOptions::read_only())
            .map_err(|e| map_open_error(e, "ledger_permissions"))?;
        Ok(Ledger {
            db,
            cache: PartCache::new(),
            limits: HistoryLimits::default(),
            tail_bytes: history::MAX_LEDGER_BYTES,
        })
    }

    /// Python `Ledger.add(kind, body)`.
    pub fn add(&mut self, kind: &str, body: &Value) -> CoreResult<()> {
        if self.db.is_read_only() {
            return reject("read_only_connection");
        }
        history::append(&mut self.db, kind, body, Some(&mut self.cache), &self.limits)
    }

    /// Python `Ledger.verify(deadline)`: full verification without the
    /// prefix cache (every sealed object is re-inspected).
    pub fn verify(&self, deadline: Deadline) -> CoreResult<VerifySummary> {
        history::verify(&self.db, self.db.path().as_path(), None, &self.limits, deadline)
    }

    /// The database path.
    pub fn path(&self) -> &Path {
        self.db.path().as_path()
    }

    /// The open database (read queries, tests).
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// The open database, mutably (explicit maintenance only).
    pub fn db_mut(&mut self) -> &mut Db {
        &mut self.db
    }

    /// The recorded chain head.
    pub fn head(&self) -> CoreResult<Option<(i64, spud_proto::Sha256Hex)>> {
        history::recorded_head(&self.db)
    }

    /// Close, reporting errors.
    pub fn close(self) -> CoreResult<()> {
        self.db.close().map_err(CoreError::from)
    }

    /// Keep records out of the maintenance reserve.
    fn limit_records(&self) -> CoreResult<()> {
        limit_pages(&self.db, self.tail_bytes.saturating_sub(MAINTENANCE_RESERVE_BYTES))
    }

    /// Run `f` with the whole 64 MiB tail usable, then set the records' limit again.
    pub(crate) fn with_maintenance_room<T>(&mut self, f: impl FnOnce(&mut Ledger) -> CoreResult<T>) -> CoreResult<T> {
        limit_pages(&self.db, self.tail_bytes)?;
        let result = f(self);
        let limited = self.limit_records();
        let value = result?;
        limited?;
        Ok(value)
    }

    pub(crate) fn parts_mut(&mut self) -> (&mut Db, &mut PartCache) {
        (&mut self.db, &mut self.cache)
    }
}

impl LedgerSink for Ledger {
    fn append(&mut self, kind: &str, body: &Value) -> CoreResult<()> {
        self.add(kind, body)
    }
}
