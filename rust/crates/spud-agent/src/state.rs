//! The agent's private state database (Rust-owned: WAL, FULL, foreign keys on).
//!
//! One SQLite file in the 0700 state directory holds every durable cursor,
//! gap, quarantine marker, FIM baseline row, health counter and the spool.
//! It is opened only through `spud-store` (CONVENTIONS §5). Python never opens
//! it, so forward-only migrations are allowed.
//!
//! Time columns are integer milliseconds (`*_ms`), not Python REAL seconds.

use crate::error::AgentError;
use spud_store::migrate::{Migration, migrate};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use spud_store::{Db, DbPath, OpenOptions, open_rw};
use std::path::Path;

/// File name inside the state directory.
pub const STATE_DB_NAME: &str = "agent-state.sqlite";
/// Storage budget: 64 MiB spool + 8 MiB recovery workspace (AGENT-REA §4, §11).
pub const STATE_DB_MAX_BYTES: u64 = 72 * 1024 * 1024;
/// SQLite page cache of all the sensor's connections together (AGENT-REA §4: cap total
/// storage cache at 512 KiB).
pub const STATE_DB_CACHE_KIB: u32 = 512;
/// Page cache of each connection that moves records: the supervisor's, its spool's and the
/// uplink's delivery. SQLite gives every connection a cache of its own, so [`STATE_DB_CACHE_KIB`]
/// is shared out. A bound on memory only: a transaction that changes more pages than fit
/// writes some to the log early, still uncommitted, as one over the total always did.
pub(crate) const RECORDS_DB_CACHE_KIB: u32 = 128;
/// Page cache of each of the uplink's two small connections: its schedule and its bookkeeping.
pub(crate) const UPLINK_DB_CACHE_KIB: u32 = 32;
/// Page cache of the black box's read-only evidence connection.
pub(crate) const EVIDENCE_DB_CACHE_KIB: u32 = 64;
// All the connections a supervised sensor keeps.
const _: () =
    assert!(3 * RECORDS_DB_CACHE_KIB + 2 * UPLINK_DB_CACHE_KIB + EVIDENCE_DB_CACHE_KIB <= STATE_DB_CACHE_KIB);

/// Schema migrations. Never edit an applied migration; add a new one.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "agent_state_init",
    sql: r#"
CREATE TABLE tail_cursors (
    collector_id TEXT PRIMARY KEY, device INTEGER, inode INTEGER, offset INTEGER NOT NULL DEFAULT 0,
    last_poll_ms INTEGER, last_success_ms INTEGER, gaps INTEGER NOT NULL DEFAULT 0,
    errors INTEGER NOT NULL DEFAULT 0, last_error TEXT, last_error_digest TEXT);
CREATE TABLE tail_anchors (
    collector_id TEXT PRIMARY KEY, offset INTEGER NOT NULL, digest TEXT NOT NULL);
CREATE TABLE tail_sizes (
    collector_id TEXT PRIMARY KEY, device INTEGER NOT NULL, inode INTEGER NOT NULL,
    bytes INTEGER NOT NULL, observed_ms INTEGER NOT NULL);
CREATE TABLE tail_quarantine (
    collector_id TEXT NOT NULL, device INTEGER NOT NULL, inode INTEGER NOT NULL,
    epoch INTEGER NOT NULL, start_offset INTEGER NOT NULL, digest TEXT NOT NULL,
    reason TEXT NOT NULL, length INTEGER NOT NULL, observed_ms INTEGER NOT NULL,
    reported INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(collector_id, device, inode, epoch, start_offset, digest));
CREATE TABLE gaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, collector_id TEXT NOT NULL,
    reason TEXT NOT NULL, old_device INTEGER, old_inode INTEGER, old_offset INTEGER,
    new_device INTEGER, new_inode INTEGER, old_ref TEXT, new_ref TEXT,
    observed_ms INTEGER NOT NULL, reported INTEGER NOT NULL DEFAULT 0);
CREATE INDEX gaps_unreported ON gaps(reported, id);
CREATE TABLE journal_state (
    stream TEXT PRIMARY KEY, cursor TEXT NOT NULL, boot_id TEXT NOT NULL,
    realtime_us INTEGER NOT NULL, monotonic_us INTEGER, seqnum_id TEXT, seqnum INTEGER,
    updated_ms INTEGER NOT NULL);
CREATE TABLE fim_roots (
    root_id TEXT PRIMARY KEY, path TEXT NOT NULL, established_ms INTEGER, last_scan_ms INTEGER,
    entries INTEGER NOT NULL DEFAULT 0, inventory_full INTEGER NOT NULL DEFAULT 0);
CREATE TABLE fim_baseline (
    root_id TEXT NOT NULL, path BLOB NOT NULL, kind TEXT NOT NULL,
    device INTEGER NOT NULL, inode INTEGER NOT NULL, mode INTEGER NOT NULL,
    uid INTEGER NOT NULL, gid INTEGER NOT NULL, nlink INTEGER NOT NULL, size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL, sha256 TEXT, hash_status TEXT NOT NULL,
    link_sha256 TEXT, version INTEGER NOT NULL, policy_digest TEXT NOT NULL, updated_ms INTEGER NOT NULL,
    PRIMARY KEY(root_id, path)) WITHOUT ROWID;
CREATE TABLE fim_meta (id INTEGER PRIMARY KEY CHECK (id = 1), add_version INTEGER NOT NULL);
INSERT INTO fim_meta VALUES (1, 0);
CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL CHECK (value >= 0)) WITHOUT ROWID;
CREATE TABLE latches (
    name TEXT PRIMARY KEY, first_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL,
    count INTEGER NOT NULL CHECK (count >= 1)) WITHOUT ROWID;
CREATE TABLE sequences (name TEXT PRIMARY KEY, value INTEGER NOT NULL CHECK (value >= 0)) WITHOUT ROWID;
CREATE TABLE policy_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, generation INTEGER NOT NULL, digest TEXT NOT NULL,
    decision TEXT NOT NULL, decided_ms INTEGER NOT NULL);
CREATE TABLE spool (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, source TEXT NOT NULL,
    lane TEXT NOT NULL, bytes INTEGER NOT NULL, body BLOB NOT NULL, admitted_ms INTEGER NOT NULL);
"#,
}];

/// Compiled statements kept per state connection.
pub const STATEMENT_CACHE: usize = 64;

/// Open (creating if missing) and migrate the state database in `state_dir`.
/// The directory must already be a private 0700 directory of this user.
pub fn open_state(state_dir: &Path, now_ms: i64) -> Result<Db, AgentError> {
    crate::blackbox::require_ordinary_store(state_dir)?;
    open_admitted_state(state_dir, now_ms)
}

/// Open after the caller has checked store compatibility.
pub(crate) fn open_admitted_state(state_dir: &Path, now_ms: i64) -> Result<Db, AgentError> {
    open_with_cache(state_dir, now_ms, RECORDS_DB_CACHE_KIB)
}

/// [`open_admitted_state`] for the uplink's schedule and bookkeeping, a few small rows each.
pub(crate) fn open_uplink_state(state_dir: &Path, now_ms: i64) -> Result<Db, AgentError> {
    open_with_cache(state_dir, now_ms, UPLINK_DB_CACHE_KIB)
}

fn open_with_cache(state_dir: &Path, now_ms: i64, cache_kib: u32) -> Result<Db, AgentError> {
    let path = DbPath::new(state_dir.join(STATE_DB_NAME))?;
    let opts = OpenOptions {
        max_bytes: Some(STATE_DB_MAX_BYTES),
        cache_size_kib: Some(cache_kib),
        ..OpenOptions::rust_owned()
    };
    let mut db = open_rw(&path, &opts)?;
    count_syncs(db.conn_mut())?;
    // The statements a collection repeats are kept compiled (each costs far more to
    // compile than to run); a few kilobytes each.
    db.conn().set_prepared_statement_cache_capacity(STATEMENT_CACHE);
    #[allow(clippy::cast_precision_loss)]
    let now_secs = (now_ms.max(0) as f64) / 1000.0;
    migrate(&mut db, MIGRATIONS, now_secs)?;
    ensure_gap_report_seq(&mut db)?;
    ensure_latch_retirement(&mut db)?;
    db.execute_batch(JOURNAL_RESUME_TABLE)?;
    db.execute_batch(TAIL_SKIP_TABLE)?;
    db.execute_batch(FIM_TABLES)?;
    // Order stamps of recovery evidence ([`ORDER`]); null in a row an older build wrote.
    ensure_column(&mut db, "fim_reader_state", "checked_ord", "INTEGER")?;
    // What the file watch knows is not whole now, kept across a restart ([`crate::recovery`]):
    // per root, whether its newest finished scan read everything and whether its watch was
    // last made without a read failing; how the last re-read after lost events ended.
    ensure_column(&mut db, "fim_roots", "last_scan_whole", "INTEGER")?;
    ensure_column(&mut db, "fim_roots", "watch_whole", "INTEGER")?;
    ensure_column(&mut db, "fim_loss_state", "last_episode", "TEXT")?;
    // Where a failed re-read ended in the order ([`ORDER`]), and where each root's newest
    // whole scan began: a failed re-read is covered once every root had a whole scan that
    // began after it ended.
    ensure_column(&mut db, "fim_loss_state", "episode_ord", "INTEGER")?;
    ensure_column(&mut db, "fim_roots", "whole_scan_ord", "INTEGER")?;
    // Why a root's newest finished scan was not whole, and its two file counts
    // ([`crate::fim_watch::COVERAGE_CUT_SHORT`]); read by the rich record's `fim_coverage`.
    ensure_column(&mut db, "fim_roots", "last_scan_causes", "INTEGER")?;
    ensure_column(&mut db, "fim_roots", "last_scan_content_unread", "INTEGER")?;
    ensure_column(&mut db, "fim_roots", "last_scan_reader_deferred", "INTEGER")?;
    // The `last_scan_ms` this build wrote with that coverage: an older build (rolled back to)
    // finishes scans writing only `last_scan_ms`, so a row whose time moved without this build
    // carries coverage that is not known; it is left out until this build's own next scan.
    ensure_column(&mut db, "fim_roots", "coverage_scan_ms", "INTEGER")?;
    // The run that wrote that coverage (its number in the order, taken at the file watch's
    // start), and this run's number with the scan open now: coverage is current only when
    // written by this very run ([`crate::recovery`], `fim_coverage`).
    ensure_column(&mut db, "fim_roots", "coverage_run", "INTEGER")?;
    ensure_column(&mut db, "fim_watch_now", "run_ord", "INTEGER")?;
    ensure_column(&mut db, "fim_watch_now", "scan_root", "TEXT")?;
    ensure_column(&mut db, "fim_watch_now", "scan_started_ms", "INTEGER")?;
    // The order number of the occurrence a latch row was marked for ([`latch_with`]); null in
    // a row an older build made.
    ensure_column(&mut db, "latches", "mark_ord", "INTEGER")?;
    prune_marks(&db)?;
    db.execute_batch(PACKAGE_TABLES)?;
    Ok(db)
}

/// At every opening: a mark that does not belong to the latch row it names now (the latch
/// is gone, or an older build retired it and made it again, or counted it since) goes, and
/// so do the file-watch causes when `fim_loss` is not latched with a mark of its own. An
/// older build knows neither table, so after a rollback and a new upgrade a mark could
/// otherwise outlive its fault and answer a new one.
fn prune_marks(db: &Connection) -> Result<(), AgentError> {
    db.execute_batch(
        "DELETE FROM latch_marks WHERE NOT EXISTS (SELECT 1 FROM latches l WHERE l.name = latch_marks.name
            AND l.count = latch_marks.count AND l.mark_ord = latch_marks.ord);
         DELETE FROM fim_loss_causes WHERE NOT EXISTS (SELECT 1 FROM latch_marks WHERE name = 'fim_loss');",
    )?;
    Ok(())
}

/// Added in place like the FIM tables; an older agent ignores it.
/// `package_log_state`: per `dpkg_log` / `pacman_log` source, what its last collection
/// found: `absent` (no file at the path) or `reading`, and what the file's origin is worth
/// ([`crate::package_log::origin`]). Read by the health record (`package_logs`).
/// `package_index_state`: one row, once a file watch ran with the package index: its
/// state (`absent`, `refused` with `code`, `building`, `ready`), entries and bytes kept,
/// whether it reached no bound (`complete`) and was built from the database as it is now
/// (`fresh`) ([`crate::package_owner`]). Read by the health record (`package_index`).
const PACKAGE_TABLES: &str = "CREATE TABLE IF NOT EXISTS package_log_state(source TEXT PRIMARY KEY, manager TEXT NOT NULL,
    state TEXT NOT NULL, origin TEXT NOT NULL, updated_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS package_index_state(id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL, code TEXT,
    entries INTEGER NOT NULL, bytes INTEGER NOT NULL, complete INTEGER NOT NULL, fresh INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL);";

/// The FIM tables added in place like `journal_resume`; an older agent
/// ignores them.
///
/// - `fim_watch_holes`: each watched folder that has no watch now, and why: `absent`
///   (not there on this machine), `fim_watch_unresolvable` (cannot be reached: a
///   symlink, a non-directory, or a folder this account may not enter),
///   `fim_watch_failed` (the kernel refused the watch) or `fim_watch_capacity`. The row
///   goes when the watch is made. At most [`crate::fim_watch::MAX_WATCHES`] rows per pack.
/// - `fim_root_marks`: facts about a root kept across starts. `denied:<reason>` (with the
///   folder's `rel`): a folder this account may not read had its one gap row recorded;
///   removed when the folder is watched. `reader_baselined` (rel empty): the root reader's
///   state has been read for this root in full once ([`crate::fim_reader`]).
/// - `fim_reader_state`: one row, once the root reader was found: its status (`ok`,
///   `missing`, `stale`, `refused` with `code`, `not_installed`), when its state file
///   was written and last checked, the roots it covers and what it left out (bounds,
///   budget). Read by the health record (`fim_reader`).
/// - `fim_loss_state`: one row. `open_ms` is the time of the first event loss whose
///   re-read has not finished yet (null when none); `recovered_last_ms` the time of the
///   last loss whose re-read of every affected folder finished, `reread_done_ms` when it
///   finished ([`crate::fim_watch`], "lost and recovered").
/// - `fim_watch_now`: one row, `realtime`: whether the real-time watch was made at the last
///   start (1), could not be (0), or is not configured (null). Read by [`crate::recovery`].
/// - `fim_loss_causes`: why `fim_loss` was latched since it last retired, one row per reason
///   ([`crate::fim_watch::FIM_LOSS_REASONS`]): how often, when last, the root's own id then
///   (null: none, or the whole watch), and an order (`seq`, the highest is the last).
///   Emptied when `fim_loss` retires. Read by the rich health record.
const FIM_TABLES: &str = "CREATE TABLE IF NOT EXISTS fim_watch_holes(root_id TEXT NOT NULL, rel BLOB NOT NULL,
    reason TEXT NOT NULL, since_ms INTEGER NOT NULL, PRIMARY KEY(root_id, rel)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fim_root_marks(root_id TEXT NOT NULL, mark TEXT NOT NULL, rel BLOB NOT NULL,
    at_ms INTEGER NOT NULL, PRIMARY KEY(root_id, mark, rel)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fim_loss_state(id INTEGER PRIMARY KEY CHECK(id=1), open_ms INTEGER,
    recovered_last_ms INTEGER, reread_done_ms INTEGER);
INSERT OR IGNORE INTO fim_loss_state(id) VALUES(1);
CREATE TABLE IF NOT EXISTS fim_watch_now(id INTEGER PRIMARY KEY CHECK(id=1), realtime INTEGER);
INSERT OR IGNORE INTO fim_watch_now(id) VALUES(1);
CREATE TABLE IF NOT EXISTS fim_loss_causes(reason TEXT PRIMARY KEY, count INTEGER NOT NULL, last_ms INTEGER NOT NULL,
    root_id TEXT, seq INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fim_reader_state(id INTEGER PRIMARY KEY CHECK(id=1), status TEXT NOT NULL, code TEXT,
    written_ms INTEGER, checked_ms INTEGER NOT NULL, roots INTEGER NOT NULL, omitted INTEGER NOT NULL);";

/// The `tail_skip` table, added in place like `journal_resume`:
/// per tail-kind source, where the skip of a line longer than [`crate::tail::MAX_LINE`]
/// stopped before the line's newline (a poll's byte budget, or the end of the file while
/// the line is still written). At most one row per source; the row goes when the line
/// ends. An older agent ignores the table: put back on such a state while a row exists,
/// it would read the rest of that one line as a line.
const TAIL_SKIP_TABLE: &str = "CREATE TABLE IF NOT EXISTS tail_skip(collector_id TEXT PRIMARY KEY,
    device INTEGER NOT NULL, inode INTEGER NOT NULL, epoch INTEGER NOT NULL,
    line_start INTEGER NOT NULL, offset INTEGER NOT NULL) WITHOUT ROWID;";

/// The `journal_resume` table, added in place (no new schema version, so an older agent
/// can still open the file and ignores it): per native journal stream, how its reader last
/// started or, after a lost cursor, where it resumes ([`crate::journal::Resume`]).
const JOURNAL_RESUME_TABLE: &str = "CREATE TABLE IF NOT EXISTS journal_resume(stream TEXT PRIMARY KEY,
    mode TEXT NOT NULL, since_s INTEGER, at_ms INTEGER NOT NULL) WITHOUT ROWID;";

/// Keep how the reader of `stream` last started (or, with `planned`, where it resumes
/// after a gap). An actual start also counts `journal_resume_<mode>`.
pub fn note_journal_resume(
    db: &Connection,
    stream: &str,
    resume: crate::journal::Resume,
    planned: bool,
    now_ms: i64,
) -> Result<(), AgentError> {
    db.prepare_cached(
        "INSERT INTO journal_resume(stream,mode,since_s,at_ms) VALUES(?1,?2,?3,?4)
         ON CONFLICT(stream) DO UPDATE SET mode=excluded.mode,since_s=excluded.since_s,at_ms=excluded.at_ms",
    )?
    .execute(params![stream, resume.mode.as_str(), resume.since_s, now_ms])?;
    if !planned {
        bump(db, &format!("journal_resume_{}", resume.mode.as_str()), 1)?;
    }
    Ok(())
}

/// The last start of each native journal stream: `(stream, mode, since_s)`, at most `limit`.
pub fn journal_resumes(db: &Connection, limit: usize) -> Result<Vec<(String, String, Option<i64>)>, AgentError> {
    let mut st = db.prepare_cached("SELECT stream,mode,since_s FROM journal_resume ORDER BY stream LIMIT ?1")?;
    let rows = st.query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Running time a latched condition must stay quiet before it is retired: 24 hours.
pub const LATCH_QUIET_RUN_MS: i64 = 24 * 60 * 60 * 1000;
/// Retired conditions kept in `latch_history` (the most recent).
pub const LATCH_HISTORY_ROWS: i64 = 16;
/// The counter of the agent's running time, in milliseconds (supervisor turns only; a turn
/// adds at most [`MAX_RUN_STEP_MS`], so time stopped or suspended is not counted).
pub const RUN_MS: &str = "run_ms";
/// Most running time one turn adds.
pub const MAX_RUN_STEP_MS: i64 = 60_000;

/// `latches.last_run_ms` and the `latch_history` table, added in place (no new schema
/// version, so an older agent can still open the file; it leaves `last_run_ms` NULL, which
/// [`retire_quiet_latches`] reads as "seen now").
/// `last_run_ms`: the running time ([`RUN_MS`]) when the condition was last seen.
fn ensure_latch_retirement(db: &mut Db) -> Result<(), AgentError> {
    const HAS: &str = "SELECT EXISTS(SELECT 1 FROM pragma_table_info('latches') WHERE name='last_run_ms')";
    let has: bool = db.query_row(HAS, [], |r| r.get(0))?;
    if !has {
        let tx = db.immediate()?;
        let has: bool = tx.query_row(HAS, [], |r| r.get(0))?;
        if !has {
            tx.execute_batch("ALTER TABLE latches ADD COLUMN last_run_ms INTEGER;")?;
        }
        tx.commit()?;
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS latch_history(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            first_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL, count INTEGER NOT NULL, retired_ms INTEGER NOT NULL);
",
    )?;
    // `latch_marks` of a first draft (never released) lacked the order mark: its rows prove
    // nothing, so the table is made again (a missing mark only means "not recovered").
    if table_exists(db, "latch_marks")? && !has_column(db, "latch_marks", "ord")? {
        db.execute_batch("DROP TABLE latch_marks;")?;
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS latch_marks(name TEXT PRIMARY KEY, count INTEGER NOT NULL,
            spool_high INTEGER NOT NULL, acked INTEGER, ord INTEGER NOT NULL, gap_high INTEGER NOT NULL) WITHOUT ROWID;",
    )?;
    Ok(())
}

/// Whether `table` has the column `column`.
pub fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool, AgentError> {
    Ok(db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)")?
        .query_row([table, column], |r| r.get(0))?)
}

/// Add `column` (with its SQL `decl`) to `table` when missing; an older agent ignores it.
fn ensure_column(db: &mut Db, table: &str, column: &str, decl: &str) -> Result<(), AgentError> {
    if !has_column(db, table, column)? {
        let tx = db.immediate()?;
        if !has_column(&tx, table, column)? {
            tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl};"))?;
        }
        tx.commit()?;
    }
    Ok(())
}

/// The order of faults and of the evidence that they are over, apart from any clock: a
/// durable number that only goes up (`sequences.evidence_order`). A fault takes the next one
/// when it is latched ([`latch_with`]); evidence is stamped with the value read when it
/// began ([`order_now`]). Evidence began after a fault exactly when its stamp is at least
/// the fault's number: any fault later than the stamp has a larger one.
pub const ORDER: &str = "evidence_order";

/// The current order value (see [`ORDER`]), read when a piece of evidence begins.
pub fn order_now(db: &Connection) -> Result<i64, AgentError> {
    Ok(i64::try_from(sequence(db, ORDER)?).unwrap_or(i64::MAX))
}

/// Keep `ord` as the stamp of the evidence `name` (`sequences`; never moves back). Names:
/// `evidence_turn` (a supervisor turn saved; stamped when the turn began) and
/// `evidence_health` (a health record admitted; stamped when it was built).
pub fn note_evidence(db: &Connection, name: &str, ord: i64) -> Result<(), AgentError> {
    db.prepare_cached(
        "INSERT INTO sequences(name, value) VALUES(?1, ?2)
         ON CONFLICT(name) DO UPDATE SET value = max(value, excluded.value)",
    )?
    .execute(params![name, ord.max(0)])?;
    Ok(())
}

/// The stamp of the evidence `name`, if any was kept.
pub fn evidence(db: &Connection, name: &str) -> Result<Option<i64>, AgentError> {
    Ok(db
        .prepare_cached("SELECT value FROM sequences WHERE name = ?1")?
        .query_row([name], |r| r.get(0))
        .optional()?)
}

/// Whether the state holds a table of this name (some belong to a part that may not have
/// run yet: the spool's, the supervisor's).
pub fn table_exists(db: &Connection, name: &str) -> Result<bool, AgentError> {
    Ok(db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)")?
        .query_row([name], |r| r.get(0))?)
}

/// The manager's acknowledgement so far: every spool sequence up to this one was delivered
/// and acknowledged (`None` before the spool's first start).
pub fn acked_through(db: &Connection) -> Result<Option<i64>, AgentError> {
    if !table_exists(db, "uplink_identity")? {
        return Ok(None);
    }
    Ok(db.prepare_cached("SELECT acked FROM uplink_identity WHERE id=1")?.query_row([], |r| r.get(0)).optional()?)
}

/// The `gaps.report_seq` column, added in place (no new schema version, so an older
/// agent can still open the file): the spool sequence of the `gap` event that reported
/// the row. `NULL`: not reported, or reported by an agent from before the column
/// ([`crate::health::report_gaps`] resolves those); `0`: reported to a sink that is not
/// this spool (never released); otherwise the row is deleted once an acknowledgement
/// covers that sequence ([`release_acknowledged_gaps`]).
fn ensure_gap_report_seq(db: &mut Db) -> Result<(), AgentError> {
    const HAS: &str = "SELECT EXISTS(SELECT 1 FROM pragma_table_info('gaps') WHERE name='report_seq')";
    let has: bool = db.query_row(HAS, [], |r| r.get(0))?;
    if !has {
        let tx = db.immediate()?;
        // Checked again under the write lock: another process may have added it.
        let has: bool = tx.query_row(HAS, [], |r| r.get(0))?;
        if !has {
            tx.execute_batch("ALTER TABLE gaps ADD COLUMN report_seq INTEGER;")?;
        }
        tx.commit()?;
    }
    db.execute_batch("CREATE INDEX IF NOT EXISTS gaps_report_seq ON gaps(report_seq);")?;
    Ok(())
}

/// Delete the gap rows whose reporting event the manager has acknowledged (spool
/// sequence `1..=through`), counting them in `gap_rows_released`. The loss stays
/// counted (`gaps_<source>`, the source's epoch, the latches); only the row goes, so
/// a source never stalls on a table full of gaps already reported. Returns the rows deleted.
pub fn release_acknowledged_gaps(db: &Connection, through: i64) -> Result<u64, AgentError> {
    let n = db.prepare_cached("DELETE FROM gaps WHERE report_seq BETWEEN 1 AND ?1")?.execute([through])?;
    let n = n as u64;
    bump(db, "gap_rows_released", n)?;
    Ok(n)
}

/// Gaps recorded since the state was created: the rows held plus the rows released.
pub fn gaps_recorded(db: &Connection) -> Result<u64, AgentError> {
    let held: i64 = db.query_row("SELECT count(*) FROM gaps", [], |r| r.get(0))?;
    Ok(u64::try_from(held).unwrap_or(0).saturating_add(counter(db, "gap_rows_released")?))
}

/// SQLite's own automatic checkpoint threshold, in log pages.
const AUTOCHECKPOINT_PAGES: i32 = 1000;

/// Count every commit that wrote the log as one sync ([`spud_wire::meter`]). SQLite calls this
/// hook once per such commit (WAL, `synchronous=FULL`: the log is synced at every commit), and
/// not for a write transaction that changed nothing. Setting it replaces SQLite's automatic
/// checkpoint, so it does exactly what that does: a passive checkpoint once the log holds
/// [`AUTOCHECKPOINT_PAGES`] pages, its errors ignored (a later commit tries again).
pub fn count_syncs(conn: &mut Connection) -> Result<(), AgentError> {
    conn.wal_hook(Some(|wal: &mut spud_store::rusqlite::hooks::Wal, pages: std::ffi::c_int| {
        spud_wire::meter::bump(spud_wire::meter::Meter::DbCommits);
        if pages >= AUTOCHECKPOINT_PAGES {
            // A checkpoint syncs the log and the database file.
            spud_wire::meter::add(spud_wire::meter::Meter::FileSyncs, 2);
            let _ = wal.checkpoint();
        }
        Ok(())
    }))?;
    Ok(())
}

pub(crate) const SUPERVISOR_STARTS: &str = "supervisor_starts";

/// Increase a cumulative counter. Counters only ever grow (AGENT-REA §21:
/// historical loss counters never reset on reconnect).
pub fn bump(db: &Connection, name: &str, by: u64) -> Result<(), AgentError> {
    if by == 0 {
        return Ok(());
    }
    let by = i64::try_from(by).unwrap_or(i64::MAX);
    db.prepare_cached(
        "INSERT INTO counters(name, value) VALUES(?1, ?2)
         ON CONFLICT(name) DO UPDATE SET value = value + min(excluded.value, 9223372036854775807 - value)",
    )?
    .execute(params![name, by])?;
    Ok(())
}

/// Read a counter (0 if never bumped).
pub fn counter(db: &Connection, name: &str) -> Result<u64, AgentError> {
    let v: Option<i64> =
        db.query_row("SELECT value FROM counters WHERE name = ?1", params![name], |r| r.get(0)).optional()?;
    Ok(v.and_then(|v| u64::try_from(v).ok()).unwrap_or(0))
}

/// All counters, sorted by name.
pub fn counters(db: &Connection) -> Result<Vec<(String, u64)>, AgentError> {
    let mut stmt = db.prepare("SELECT name, value FROM counters ORDER BY name LIMIT 512")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (name, v) = row?;
        out.push((name, u64::try_from(v).unwrap_or(0)));
    }
    Ok(out)
}

/// Latch a condition (a gap or tamper indication): when it was first and last seen, how
/// often, and the running time when last seen. Latches are never cleared by a heartbeat or
/// reconnect. A condition that does not recur for [`LATCH_QUIET_RUN_MS`] of running time is
/// retired ([`retire_quiet_latches`]): counted, kept in `latch_history`, no longer latched.
/// (An explicit operator review that clears one at once is still to come: TODO `spudctl
/// agent ack-latch`, which records the reviewer.)
///
/// Each time, it also notes (`latch_marks`) where delivery stood (the highest spool sequence
/// given out so far, the manager's acknowledgement so far, the highest gap row so far) and
/// the fault's place in the order ([`ORDER`]), with the latch's count, so
/// [`crate::recovery`] can tell whether evidence came after this fault without reading a
/// clock. A mark whose count is not the latch's (an older build latched it since) proves
/// nothing. All of it, with what `also` writes, is one write: all or none.
pub fn latch(db: &Connection, name: &str, now_ms: i64) -> Result<(), AgentError> {
    latch_with(db, name, now_ms, |_| Ok(()))
}

/// [`latch`], with `also` written in the same savepoint (inside the caller's transaction
/// when there is one): an error anywhere leaves none of it.
pub fn latch_with(
    db: &Connection,
    name: &str,
    now_ms: i64,
    also: impl FnOnce(&Connection) -> Result<(), AgentError>,
) -> Result<(), AgentError> {
    db.execute_batch("SAVEPOINT spud_latch")?;
    let result = latch_inner(db, name, now_ms).and_then(|()| also(db));
    match result {
        Ok(()) => {
            db.execute_batch("RELEASE spud_latch")?;
            Ok(())
        }
        Err(e) => {
            let _ = db.execute_batch("ROLLBACK TO spud_latch; RELEASE spud_latch");
            Err(e)
        }
    }
}

fn latch_inner(db: &Connection, name: &str, now_ms: i64) -> Result<(), AgentError> {
    db.prepare_cached(
        "INSERT INTO latches(name, first_ms, last_ms, count, last_run_ms)
            VALUES(?1, ?2, ?2, 1, (SELECT coalesce(max(value), 0) FROM counters WHERE name = 'run_ms'))
         ON CONFLICT(name) DO UPDATE SET last_ms = max(last_ms, excluded.last_ms),
            count = min(count + 1, 9223372036854775807), last_run_ms = excluded.last_run_ms",
    )?
    .execute(params![name, now_ms])?;
    let high = i64::try_from(sequence(db, "uplink")?).unwrap_or(i64::MAX);
    let acked = acked_through(db)?;
    let ord = order_now(db)?.checked_add(1).ok_or_else(|| crate::error::reject("sequence_overflow"))?;
    set_sequence(db, ORDER, u64::try_from(ord).unwrap_or(u64::MAX))?;
    let gap_high: i64 = db
        .prepare_cached("SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='gaps'), 0)")?
        .query_row([], |r| r.get(0))?;
    db.prepare_cached(
        "INSERT INTO latch_marks(name, count, spool_high, acked, ord, gap_high)
            SELECT name, count, ?2, ?3, ?4, ?5 FROM latches WHERE name = ?1
         ON CONFLICT(name) DO UPDATE SET count = excluded.count, spool_high = excluded.spool_high,
            acked = excluded.acked, ord = excluded.ord, gap_high = excluded.gap_high",
    )?
    .execute(params![name, high, acked, ord, gap_high])?;
    // The mark belongs to this occurrence of this row: an older build's new row has none.
    db.prepare_cached("UPDATE latches SET mark_ord = ?2 WHERE name = ?1")?.execute(params![name, ord])?;
    Ok(())
}

/// What [`latch`] noted when a condition was last seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchMark {
    /// The highest spool sequence given out then.
    pub spool_high: i64,
    /// The manager's acknowledgement then (`None`: no spool yet).
    pub acked: Option<i64>,
    /// The fault's place in the order ([`ORDER`]).
    pub ord: i64,
    /// The highest gap row id given out then.
    pub gap_high: i64,
}

/// The mark of the latch row `l` as last seen, if this build noted it then and it belongs to
/// this very occurrence: the same name, count and order number as the row carries
/// (`latches.mark_ord`, which a row an older build made or counted since does not match).
pub fn latch_mark(db: &Connection, l: &LatchRow) -> Result<Option<LatchMark>, AgentError> {
    let Some(ord) = l.mark_ord else { return Ok(None) };
    let count = i64::try_from(l.count).unwrap_or(i64::MAX);
    Ok(db
        .prepare_cached(
            "SELECT spool_high, acked, ord, gap_high FROM latch_marks WHERE name = ?1 AND count = ?2 AND ord = ?3",
        )?
        .query_row(params![l.name, count, ord], |r| {
            Ok(LatchMark { spool_high: r.get(0)?, acked: r.get(1)?, ord: r.get(2)?, gap_high: r.get(3)? })
        })
        .optional()?)
}

/// One latched (or retired) condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatchRow {
    pub name: String,
    pub first_ms: i64,
    pub last_ms: i64,
    pub count: u64,
    /// Latched: running time since it was last seen (ms). Retired: when it was retired (ms
    /// since the epoch).
    pub mark_ms: i64,
    /// Latched: the order number of the occurrence this build marked it for (none: an older
    /// build made it, or nothing marked it). Retired: none.
    pub mark_ord: Option<i64>,
}

/// Latched conditions, the most recently seen first (at most `limit`).
pub fn latch_rows(db: &Connection, limit: usize) -> Result<Vec<LatchRow>, AgentError> {
    let run = i64::try_from(counter(db, RUN_MS)?).unwrap_or(i64::MAX);
    let mut st = db.prepare_cached(
        "SELECT name, first_ms, last_ms, count, coalesce(last_run_ms, ?2), mark_ord FROM latches
            ORDER BY last_ms DESC, name LIMIT ?1",
    )?;
    let rows = st.query_map(params![i64::try_from(limit).unwrap_or(256), run], |r| {
        Ok(LatchRow {
            name: r.get(0)?,
            first_ms: r.get(1)?,
            last_ms: r.get(2)?,
            count: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
            mark_ms: run.saturating_sub(r.get::<_, i64>(4)?).max(0),
            mark_ord: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Retired conditions, the most recently retired first (at most `limit`).
pub fn latch_history(db: &Connection, limit: usize) -> Result<Vec<LatchRow>, AgentError> {
    let mut st = db.prepare_cached(
        "SELECT name, first_ms, last_ms, count, retired_ms FROM latch_history ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = st.query_map([i64::try_from(limit).unwrap_or(256)], |r| {
        Ok(LatchRow {
            name: r.get(0)?,
            first_ms: r.get(1)?,
            last_ms: r.get(2)?,
            count: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
            mark_ms: r.get(4)?,
            mark_ord: None,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Add running time (the supervisor, once per saved turn; at most [`MAX_RUN_STEP_MS`] per turn).
pub fn add_run_time(db: &Connection, ms: u64) -> Result<(), AgentError> {
    bump(db, RUN_MS, ms)
}

/// Retire every latched condition not seen for [`LATCH_QUIET_RUN_MS`] of running time: move
/// it to `latch_history` (the newest [`LATCH_HISTORY_ROWS`] are kept), count it in
/// `latches_retired` and, as any change of fault state, in `fault_transitions` (so a rich
/// health record says so). A condition without a running-time mark (latched by an agent
/// from before retirement existed) is marked now: it retires after 24 hours of running
/// from here unless it recurs. Returns the conditions retired.
pub fn retire_quiet_latches(db: &Connection, now_ms: i64) -> Result<Vec<String>, AgentError> {
    let run = i64::try_from(counter(db, RUN_MS)?).unwrap_or(i64::MAX);
    db.prepare_cached("UPDATE latches SET last_run_ms = ?1 WHERE last_run_ms IS NULL")?.execute([run])?;
    let quiet: Vec<String> = {
        let mut st = db.prepare_cached("SELECT name FROM latches WHERE last_run_ms <= ?1 ORDER BY name LIMIT 256")?;
        let rows = st.query_map([run.saturating_sub(LATCH_QUIET_RUN_MS)], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    if quiet.is_empty() {
        return Ok(quiet);
    }
    for name in &quiet {
        db.prepare_cached(
            "INSERT INTO latch_history(name, first_ms, last_ms, count, retired_ms)
                SELECT name, first_ms, last_ms, count, ?2 FROM latches WHERE name = ?1",
        )?
        .execute(params![name, now_ms])?;
        db.prepare_cached("DELETE FROM latches WHERE name = ?1")?.execute([name])?;
        db.prepare_cached("DELETE FROM latch_marks WHERE name = ?1")?.execute([name])?;
        if name == "fim_loss" && table_exists(db, "fim_loss_causes")? {
            // Its causes are counted since it was last retired, as its own count is.
            db.prepare_cached("DELETE FROM fim_loss_causes")?.execute([])?;
        }
    }
    db.prepare_cached(
        "DELETE FROM latch_history WHERE id NOT IN (SELECT id FROM latch_history ORDER BY id DESC LIMIT ?1)",
    )?
    .execute([LATCH_HISTORY_ROWS])?;
    let n = quiet.len() as u64;
    bump(db, "latches_retired", n)?;
    bump(db, "fault_transitions", n)?;
    Ok(quiet)
}

/// Latched condition names.
pub fn latches(db: &Connection) -> Result<Vec<String>, AgentError> {
    let mut stmt = db.prepare("SELECT name FROM latches ORDER BY name LIMIT 256")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Current value of a durable sequence (0 if unset).
pub fn sequence(db: &Connection, name: &str) -> Result<u64, AgentError> {
    let v: Option<i64> =
        db.query_row("SELECT value FROM sequences WHERE name = ?1", params![name], |r| r.get(0)).optional()?;
    Ok(v.and_then(|v| u64::try_from(v).ok()).unwrap_or(0))
}

/// Advance a durable sequence to `value` (refuses to move backwards).
pub fn set_sequence(db: &Connection, name: &str, value: u64) -> Result<(), AgentError> {
    let v = i64::try_from(value).map_err(|_| crate::error::reject("sequence_overflow"))?;
    let changed = db.execute(
        "INSERT INTO sequences(name, value) VALUES(?1, ?2)
         ON CONFLICT(name) DO UPDATE SET value = excluded.value WHERE excluded.value > sequences.value",
        params![name, v],
    )?;
    if changed == 0 && sequence(db, name)? != value {
        return Err(crate::error::reject("sequence_regression"));
    }
    Ok(())
}

/// [`record_gap`] without the `source_loss` latch: for a loss whose latch waits on its
/// repair (a FIM event loss waits on the re-read of the folders it touched; the caller
/// latches if that does not finish). The row and its count are the same.
pub fn record_gap_held(
    db: &Connection,
    source: &str,
    collector_id: &str,
    reason: &str,
    now_ms: i64,
) -> Result<(), AgentError> {
    db.execute(
        "INSERT INTO gaps(source, collector_id, reason, observed_ms) VALUES(?1, ?2, ?3, ?4)",
        params![source, collector_id, reason, now_ms],
    )?;
    bump(db, &format!("gaps_{source}"), 1)?;
    Ok(())
}

/// Record a gap row (all sources). It is reported to the sink later by
/// [`crate::health::report_gaps`], and deleted once the manager has acknowledged that
/// report ([`release_acknowledged_gaps`]).
#[allow(clippy::too_many_arguments)]
pub fn record_gap(
    db: &Connection,
    source: &str,
    collector_id: &str,
    reason: &str,
    old: (Option<u64>, Option<u64>, Option<u64>),
    new: (Option<u64>, Option<u64>),
    refs: (Option<&str>, Option<&str>),
    now_ms: i64,
) -> Result<(), AgentError> {
    let o = |v: Option<u64>| v.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
    db.execute(
        "INSERT INTO gaps(source, collector_id, reason, old_device, old_inode, old_offset, new_device, new_inode,
                          old_ref, new_ref, observed_ms)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![source, collector_id, reason, o(old.0), o(old.1), o(old.2), o(new.0), o(new.1), refs.0, refs.1, now_ms],
    )?;
    bump(db, &format!("gaps_{source}"), 1)?;
    let known: bool =
        db.query_row("SELECT EXISTS(SELECT 1 FROM latches WHERE name='source_loss')", [], |r| r.get(0))?;
    latch(db, "source_loss", now_ms)?;
    if !known {
        bump(db, "fault_transitions", 1)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::os::unix::fs::PermissionsExt;

    pub fn tmpdir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_only_grow_and_sequences_never_regress() {
        let dir = testutil::tmpdir();
        let db = open_state(dir.path(), 1_000).unwrap();
        bump(&db, "x", 2).unwrap();
        bump(&db, "x", 3).unwrap();
        assert_eq!(counter(&db, "x").unwrap(), 5);
        set_sequence(&db, "seq", 4).unwrap();
        set_sequence(&db, "seq", 4).unwrap();
        assert_eq!(set_sequence(&db, "seq", 3).unwrap_err().code(), "sequence_regression");
        assert_eq!(sequence(&db, "seq").unwrap(), 4);
        latch(&db, "gap_a", 5).unwrap();
        latch(&db, "gap_a", 6).unwrap();
        assert_eq!(latches(&db).unwrap(), vec!["gap_a".to_owned()]);
    }

    /// A condition quiet for 24 hours of running is retired (counted, kept in the history,
    /// no longer latched); one that recurs is not; wall-clock time alone retires nothing.
    #[test]
    fn a_quiet_latch_retires_after_a_day_of_running_and_a_recurring_one_stays() {
        let dir = testutil::tmpdir();
        let db = open_state(dir.path(), 1_000).unwrap();
        latch(&db, "old", 1_000).unwrap();
        latch(&db, "busy", 1_000).unwrap();
        // A month later by the clock, but no running time: nothing retires.
        assert!(retire_quiet_latches(&db, 30 * LATCH_QUIET_RUN_MS).unwrap().is_empty());
        add_run_time(&db, (LATCH_QUIET_RUN_MS / 2) as u64).unwrap();
        latch(&db, "busy", 2_000).unwrap();
        latch(&db, "busy", 3_000).unwrap();
        add_run_time(&db, (LATCH_QUIET_RUN_MS / 2) as u64 - 1).unwrap();
        assert!(retire_quiet_latches(&db, 4_000).unwrap().is_empty());
        let rows = latch_rows(&db, 8).unwrap();
        assert_eq!(rows[0].name, "busy");
        assert_eq!((rows[0].first_ms, rows[0].last_ms, rows[0].count), (1_000, 3_000, 3));
        assert_eq!(rows[1].mark_ms, LATCH_QUIET_RUN_MS - 1, "old: quiet for a day less a millisecond");
        add_run_time(&db, 1).unwrap();
        assert_eq!(retire_quiet_latches(&db, 5_000).unwrap(), vec!["old".to_owned()]);
        assert_eq!(latches(&db).unwrap(), vec!["busy".to_owned()]);
        assert_eq!(counter(&db, "latches_retired").unwrap(), 1);
        assert_eq!(counter(&db, "fault_transitions").unwrap(), 1);
        let history = latch_history(&db, 4).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!((history[0].name.as_str(), history[0].count, history[0].mark_ms), ("old", 1, 5_000));
        // It comes back: latched afresh, first seen now.
        latch(&db, "old", 6_000).unwrap();
        let back = latch_rows(&db, 8).unwrap().into_iter().find(|r| r.name == "old").unwrap();
        assert_eq!((back.first_ms, back.count, back.mark_ms), (6_000, 1, 0));
        // An agent from before this left a row without a mark: marked now, retired a day later.
        db.execute("UPDATE latches SET last_run_ms=NULL WHERE name='busy'", []).unwrap();
        add_run_time(&db, LATCH_QUIET_RUN_MS as u64).unwrap();
        assert_eq!(retire_quiet_latches(&db, 7_000).unwrap(), vec!["old".to_owned()]);
        add_run_time(&db, LATCH_QUIET_RUN_MS as u64).unwrap();
        assert_eq!(retire_quiet_latches(&db, 8_000).unwrap(), vec!["busy".to_owned()]);
        assert!(latches(&db).unwrap().is_empty());
        // The history keeps the newest rows only.
        for i in 0..20 {
            latch(&db, &format!("c{i:02}"), 9_000).unwrap();
        }
        add_run_time(&db, LATCH_QUIET_RUN_MS as u64).unwrap();
        assert_eq!(retire_quiet_latches(&db, 10_000).unwrap().len(), 20);
        let kept: i64 = db.query_row("SELECT count(*) FROM latch_history", [], |r| r.get(0)).unwrap();
        assert_eq!(kept, LATCH_HISTORY_ROWS);
        assert_eq!(counter(&db, "latches_retired").unwrap(), 23);
    }

    /// A latch and what is written with it are one write: an error in either leaves none.
    #[test]
    fn a_latch_and_what_goes_with_it_are_all_or_none() {
        let dir = testutil::tmpdir();
        let db = open_state(dir.path(), 1).unwrap();
        let err = latch_with(&db, "fault_a", 1_000, |db| {
            bump(db, "written_with_it", 1)?;
            Err(crate::error::reject("made_up_failure"))
        });
        assert_eq!(err.unwrap_err().code(), "made_up_failure");
        assert!(latches(&db).unwrap().is_empty());
        assert_eq!(counter(&db, "written_with_it").unwrap(), 0);
        assert_eq!(order_now(&db).unwrap(), 0);
        latch_with(&db, "fault_a", 2_000, |db| bump(db, "written_with_it", 1)).unwrap();
        assert_eq!(latches(&db).unwrap(), vec!["fault_a".to_owned()]);
        assert_eq!(counter(&db, "written_with_it").unwrap(), 1);
        let row = latch_rows(&db, 8).unwrap().pop().unwrap();
        let mark = latch_mark(&db, &row).unwrap().unwrap();
        assert_eq!(mark.ord, 1);
    }

    /// The connections' page caches fit the total together, and nothing else about a
    /// connection changed with their size.
    #[test]
    fn the_page_caches_of_all_connections_fit_the_total() {
        let dir = testutil::tmpdir();
        let mut dbs: Vec<Db> = (0..3).map(|_| open_state(dir.path(), 1).unwrap()).collect();
        dbs.extend((0..2).map(|_| open_uplink_state(dir.path(), 1).unwrap()));
        let pragma = |db: &Db, name: &str| db.pragma_query_value(None, name, |r| r.get::<_, i64>(0)).unwrap();
        // A negative `cache_size` is in KiB.
        let kib: i64 = dbs.iter().map(|db| -pragma(db, "cache_size")).sum();
        assert!(kib > 0 && kib + i64::from(EVIDENCE_DB_CACHE_KIB) <= i64::from(STATE_DB_CACHE_KIB), "{kib} KiB");
        for db in &dbs {
            let mode: String = db.pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
            assert_eq!(mode, "wal");
            assert_eq!(pragma(db, "synchronous"), 2, "FULL");
            assert_eq!((pragma(db, "busy_timeout"), pragma(db, "mmap_size"), pragma(db, "foreign_keys")), (3_000, 0, 1));
        }
    }

    /// A transaction many times larger than the page cache (its pages go to the log before
    /// the commit) is still all or nothing, and no other connection sees any of it early.
    #[test]
    fn a_transaction_larger_than_the_page_cache_is_all_or_nothing() {
        const ROWS: i64 = 400;
        const BODY: usize = 4096;
        assert!(ROWS as usize * BODY > 10 * 1024 * UPLINK_DB_CACHE_KIB as usize);
        let dir = testutil::tmpdir();
        let mut db = open_uplink_state(dir.path(), 1).unwrap();
        let other = open_state(dir.path(), 1).unwrap();
        let rows = |db: &Connection| -> (i64, i64) {
            db.query_row("SELECT count(*),coalesce(sum(length(body)),0) FROM spool", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
        };
        for commit in [false, true] {
            let tx = db.immediate().unwrap();
            for n in 0..ROWS {
                tx.execute(
                    "INSERT INTO spool(event_id,source,lane,bytes,body,admitted_ms) VALUES(?1,'tail','data',?2,?3,1)",
                    params![format!("e{n}"), BODY as i64, vec![b'x'; BODY]],
                )
                .unwrap();
            }
            assert_eq!(rows(&other), (0, 0), "nothing is seen before the commit");
            if commit {
                tx.commit().unwrap();
            } else {
                tx.rollback().unwrap();
                assert_eq!(rows(&db), (0, 0));
            }
        }
        drop(db);
        let reopened = open_state(dir.path(), 2).unwrap();
        for db in [&reopened, &other] {
            assert_eq!(rows(db), (ROWS, ROWS * BODY as i64));
            let check: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
            assert_eq!(check, "ok");
        }
    }

    #[test]
    fn reopen_is_idempotent() {
        let dir = testutil::tmpdir();
        drop(open_state(dir.path(), 1).unwrap());
        let db = open_state(dir.path(), 2).unwrap();
        assert_eq!(spud_store::migrate::current_version(&db).unwrap(), 1);
    }
}
