//! Port of `defense-speed-v1/test_sqlite_lock_preservation.py` (TEST-PROGRAM I-2, VQ-52).
//!
//! A first connection holds a write lock (`BEGIN IMMEDIATE`). A second opener
//! in the *same process* then runs. An external process (this test binary
//! re-executed as a probe) must still be refused the write lock. If any
//! opener had opened and closed a raw descriptor on the database inode, the
//! process's POSIX locks would be gone and the probe would acquire the lock.
//!
//! The `hazard_control_*` tests prove the probe is sensitive: they perform the
//! forbidden raw open/close deliberately and assert that the lock IS lost.

use spud_store::migrate::{Migration, migrate};
use spud_store::rusqlite::{Connection, OpenFlags};
use spud_store::{Db, DbPath, JournalMode, OpenOptions, StoreError, open_ro, open_rw};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// A private (0700) temporary directory. `tempfile::tempdir()` creates 0755
/// directories, which spud-store correctly refuses as database parents.
fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().expect("tempdir")
}


const PROBE_ENV: &str = "SPUD_STORE_LOCK_PROBE";

/// Child-process side. Does nothing unless the probe env var is set.
#[test]
fn external_writer_probe() {
    let Ok(path) = std::env::var(PROBE_ENV) else { return };
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&path, flags).expect("probe open");
    conn.busy_timeout(Duration::ZERO).expect("timeout");
    match conn.execute_batch("BEGIN IMMEDIATE") {
        Ok(()) => {
            let _ = conn.execute_batch("ROLLBACK");
            println!("PROBE_RESULT=acquired");
        }
        Err(e) => match StoreError::from(e) {
            StoreError::Busy => println!("PROBE_RESULT=blocked"),
            other => println!("PROBE_RESULT=error {other}"),
        },
    }
}

/// Parent side: run the probe in a separate process (separate POSIX lock owner).
fn external_writer_blocked(path: &Path) -> bool {
    let exe = std::env::current_exe().expect("current exe");
    let out = Command::new(exe)
        .args(["external_writer_probe", "--exact", "--nocapture", "--test-threads=1"])
        .env(PROBE_ENV, path)
        .output()
        .expect("spawn probe");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // libtest prints "test external_writer_probe ... " before the probe's own output.
    let result = stdout
        .split("PROBE_RESULT=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no probe result: {stdout}"));
    match result {
        "blocked" => true,
        "acquired" => false,
        other => panic!("probe failed: {other} ({stdout})"),
    }
}

fn opts(mode: JournalMode) -> OpenOptions {
    OpenOptions { journal_mode: mode, ..OpenOptions::rust_owned() }
}

const LEDGER: &[Migration] = &[Migration {
    version: 1,
    name: "ledger_entries",
    sql: "CREATE TABLE IF NOT EXISTS entries (seq INTEGER PRIMARY KEY, kind TEXT, body TEXT, previous TEXT, hash TEXT);",
}];

fn ledger(path: &DbPath, mode: JournalMode) -> Db {
    let mut db = open_rw(path, &opts(mode)).expect("open ledger");
    migrate(&mut db, LEDGER, 1.0).expect("migrate");
    db
}

fn second_ledger_constructor_preserves_lock(mode: JournalMode) {
    let dir = private_tempdir();
    let path = DbPath::new(dir.path().join("ledger.sqlite")).expect("path");
    let first = ledger(&path, mode);
    first.execute_batch("BEGIN IMMEDIATE").expect("first takes the write lock");
    assert!(external_writer_blocked(path.as_path()), "precondition: first connection blocks writers");
    // Second constructor on the existing, write-locked database (succeeds: read-only work).
    let second = open_rw(&path, &opts(mode)).expect("second opener");
    let entries: i64 = second.query_row("SELECT count(*) FROM entries", [], |r| r.get(0)).expect("read");
    assert_eq!(entries, 0);
    assert!(external_writer_blocked(path.as_path()), "second opener must not release the first writer's lock");
    drop(second);
    assert!(external_writer_blocked(path.as_path()), "closing the second connection must not release it either");
    first.execute_batch("ROLLBACK").expect("rollback");
    assert!(!external_writer_blocked(path.as_path()), "lock released after rollback");
}

/// Port of `test_second_ledger_constructor_preserves_existing_writer_lock` (DELETE journal, as Python).
#[test]
fn test_second_ledger_constructor_preserves_existing_writer_lock() {
    second_ledger_constructor_preserves_lock(JournalMode::Delete);
}

/// Same, for Rust-owned WAL databases.
#[test]
fn test_second_ledger_constructor_preserves_existing_writer_lock_wal() {
    second_ledger_constructor_preserves_lock(JournalMode::Wal);
}

fn failed_queue_constructor_preserves_lock(mode: JournalMode) {
    let dir = private_tempdir();
    let path = DbPath::new(dir.path().join("queue.sqlite")).expect("path");
    let first = ledger(&path, mode);
    first.execute_batch("BEGIN IMMEDIATE").expect("lock");
    // A constructor that needs the write lock fails (busy) and is dropped.
    let short = OpenOptions { busy_timeout: Duration::from_millis(50), ..opts(mode) };
    let mut second = open_rw(&path, &short).expect("open succeeds");
    let more: &[Migration] = &[LEDGER[0], Migration { version: 2, name: "queue", sql: "CREATE TABLE events(id TEXT PRIMARY KEY);" }];
    let err = migrate(&mut second, more, 2.0).expect_err("queue constructor must fail while locked");
    assert!(err.is_busy(), "expected busy, got {}", err.code());
    drop(second);
    assert!(external_writer_blocked(path.as_path()), "failed constructor must not release the first writer's lock");
    first.execute_batch("ROLLBACK").expect("rollback");
}

/// Port of `test_failed_queue_constructor_preserves_existing_writer_lock`.
#[test]
fn test_failed_queue_constructor_preserves_existing_writer_lock() {
    failed_queue_constructor_preserves_lock(JournalMode::Delete);
}

/// Same, for WAL databases.
#[test]
fn test_failed_queue_constructor_preserves_existing_writer_lock_wal() {
    failed_queue_constructor_preserves_lock(JournalMode::Wal);
}

/// TEST-PROGRAM I-2: read-only openers (`ReadOnlyQueue`, case queries) preserve the lock.
#[test]
fn read_only_opener_preserves_existing_writer_lock() {
    for mode in [JournalMode::Delete, JournalMode::Wal] {
        let dir = private_tempdir();
        let path = DbPath::new(dir.path().join("queue.sqlite")).expect("path");
        let first = ledger(&path, mode);
        first.execute_batch("BEGIN IMMEDIATE").expect("lock");
        let reader = open_ro(&path, &OpenOptions::read_only()).expect("reader");
        let n: i64 = reader.query_row("SELECT count(*) FROM entries", [], |r| r.get(0)).expect("read");
        assert_eq!(n, 0);
        drop(reader);
        assert!(external_writer_blocked(path.as_path()), "{mode:?}: reader must not release the lock");
        first.execute_batch("ROLLBACK").expect("rollback");
    }
}

/// An opener rejected by the metadata checks never touches the inode.
#[test]
fn rejected_opener_preserves_existing_writer_lock() {
    use std::os::unix::fs::PermissionsExt;
    let dir = private_tempdir();
    let path = DbPath::new(dir.path().join("ledger.sqlite")).expect("path");
    let first = ledger(&path, JournalMode::Delete);
    first.execute_batch("BEGIN IMMEDIATE").expect("lock");
    std::fs::set_permissions(path.as_path(), std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let err = open_rw(&path, &opts(JournalMode::Delete)).expect_err("wide mode refused");
    assert_eq!(err.code(), "file_permissions");
    assert!(external_writer_blocked(path.as_path()));
    first.execute_batch("ROLLBACK").expect("rollback");
}

/// The raw-descriptor helpers refuse a live database inode instead of releasing its locks.
#[test]
fn private_file_helpers_refuse_open_database_inode() {
    use spud_store::fs::{ModeRule, read_private_file_bounded, write_private_file_atomic};
    let dir = private_tempdir();
    let path = DbPath::new(dir.path().join("ledger.sqlite")).expect("path");
    let first = ledger(&path, JournalMode::Delete);
    first.execute_batch("BEGIN IMMEDIATE").expect("lock");
    let err = read_private_file_bounded(path.as_path(), 1 << 20, ModeRule::OwnerOnly).expect_err("refused");
    assert_eq!(err.code(), "open_database_inode");
    let err = write_private_file_atomic(path.as_path(), b"x").expect_err("refused");
    assert_eq!(err.code(), "open_database_inode");
    assert!(external_writer_blocked(path.as_path()));
    first.execute_batch("ROLLBACK").expect("rollback");
}

/// Regression for `retention.py:30-41` (`private_file` opens and closes the
/// existing cold database): attaching the cold database must not release a
/// write lock that another connection in this process holds on it.
#[test]
fn test_retention_attach_preserves_cold_writer_lock() {
    let dir = private_tempdir();
    let hot = DbPath::new(dir.path().join("queue.sqlite")).expect("hot");
    let cold = DbPath::new(dir.path().join("cold.sqlite")).expect("cold");
    let shared = OpenOptions::python_shared();
    let cold_writer = open_rw(&cold, &shared).expect("cold writer");
    cold_writer.execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY); BEGIN IMMEDIATE;").expect("lock cold");
    let mut queue = open_rw(&hot, &shared).expect("hot");
    let keep_mode = OpenOptions { journal_mode: JournalMode::Preserve, ..shared.clone() };
    queue.attach(&cold, "cold", &keep_mode).expect("attach");
    let n: i64 = queue.query_row("SELECT count(*) FROM cold.events", [], |r| r.get(0)).expect("read cold");
    assert_eq!(n, 0);
    queue.detach("cold").expect("detach");
    drop(queue);
    assert!(external_writer_blocked(cold.as_path()), "attach/detach must not release the cold writer's lock");
    cold_writer.execute_batch("ROLLBACK").expect("rollback");
}

/// Probe sensitivity (DELETE journal): the forbidden pattern loses the lock.
#[test]
fn hazard_control_raw_open_close_releases_lock_in_delete_mode() {
    let dir = private_tempdir();
    let path = DbPath::new(dir.path().join("ledger.sqlite")).expect("path");
    let first = ledger(&path, JournalMode::Delete);
    first.execute_batch("BEGIN IMMEDIATE").expect("lock");
    assert!(external_writer_blocked(path.as_path()));
    // The pre-fix Python pattern: os.open(existing db) ... os.close(fd).
    drop(std::fs::File::open(path.as_path()).expect("raw open"));
    assert!(!external_writer_blocked(path.as_path()), "control: raw close must drop the process's POSIX locks");
    let _ = first.execute_batch("ROLLBACK");
}

/// Probe sensitivity (WAL): the same hazard applies to the `-shm` companion.
#[test]
fn hazard_control_raw_open_close_of_shm_releases_lock_in_wal_mode() {
    let dir = private_tempdir();
    let path = DbPath::new(dir.path().join("ledger.sqlite")).expect("path");
    let first = ledger(&path, JournalMode::Wal);
    first.execute_batch("BEGIN IMMEDIATE").expect("lock");
    assert!(external_writer_blocked(path.as_path()));
    drop(std::fs::File::open(path.companion("-shm")).expect("raw open shm"));
    assert!(!external_writer_blocked(path.as_path()), "control: raw close of -shm must drop the WAL write lock");
    let _ = first.execute_batch("ROLLBACK");
}
