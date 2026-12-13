//! Wave 19E chaos and red-team suite for the store: a full disk, a crash in the middle of a write,
//! damaged files, and something else put where the database should be.
//!
//! What is claimed, and what SQLite cannot give: a torn or damaged write-ahead log is recovered to a
//! whole committed prefix, never to a torn or reordered row, and never past what was already in the
//! main file. A log that lost its end looks exactly like a log that was never written that far, so
//! that loss is not reported by SQLite and no test here says it is. SQLite has no page checksums
//! either: damage to the structure of a page is detected, a changed byte inside one value is not.
#![forbid(unsafe_code)]

use spud_store::capacity::Capacity;
use spud_store::fs::{self as sfs, ModeRule};
use spud_store::migrate::{Migration, current_version, migrate};
use spud_store::{Create, Db, DbPath, OpenOptions, StoreError, open_ro, open_rw, rusqlite};
use std::collections::BTreeMap;
use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn path(p: &Path) -> DbPath {
    DbPath::new(p).unwrap()
}
fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
}
fn fifo(p: &Path) {
    nix::unistd::mkfifo(p, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
}
/// Run `f` on a thread of its own and fail, rather than hang the suite, when it does not return.
fn in_time<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("{what}: hung or panicked"))
}
/// Copy from another process: opening and closing the files of a live database in this one would
/// drop the locks SQLite holds on them.
fn copy_live(from: &Path, to: &Path) {
    let ok = Command::new("/usr/bin/cp").arg("--").arg(from).arg(to).status().unwrap().success();
    assert!(ok, "cp {}", from.display());
    chmod(to, 0o600);
}
fn body(id: i64) -> String {
    format!("{id:08}").repeat(25)
}
fn create(db: &Db) {
    db.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, body TEXT NOT NULL); CREATE INDEX t_body ON t(body);").unwrap();
}
fn insert(db: &mut Db, ids: std::ops::Range<i64>) {
    let tx = db.immediate().unwrap();
    for id in ids {
        tx.execute("INSERT INTO t VALUES(?1, ?2)", rusqlite::params![id, body(id)]).unwrap();
    }
    tx.commit().unwrap();
}
fn rows(db: &Db) -> Result<Vec<(i64, String)>, rusqlite::Error> {
    let mut stmt = db.prepare("SELECT id, body FROM t NOT INDEXED ORDER BY id")?;
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
}
fn sound(db: &Db) -> bool {
    let check = || -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = db.prepare("PRAGMA integrity_check")?;
        stmt.query_map([], |r| r.get(0))?.collect()
    };
    check().is_ok_and(|r| r == ["ok"])
}
/// Exactly the rows `0..n`, whole and in order.
fn expected(n: i64) -> Vec<(i64, String)> {
    (0..n).map(|id| (id, body(id))).collect()
}
/// Open read-only and read everything: the rows, or why not.
fn verdict(p: &Path) -> Result<Vec<(i64, String)>, String> {
    let db = open_ro(&path(p), &OpenOptions::read_only()).map_err(|e| e.code().to_owned())?;
    if !sound(&db) {
        return Err("integrity_check".into());
    }
    rows(&db).map_err(|e| StoreError::from(e).code().to_owned())
}
/// Every name in `d`, with what it is and what it holds.
fn inventory(d: &Path) -> BTreeMap<PathBuf, (u32, u64, Vec<u8>)> {
    std::fs::read_dir(d)
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            let data = if m.is_file() { std::fs::read(&p).unwrap() } else { Vec::new() };
            (p, (m.mode(), m.nlink(), data))
        })
        .collect()
}

// --- a full disk ---------------------------------------------------------------------------------

fn both_journal_modes() -> [OpenOptions; 2] {
    [OpenOptions::rust_owned(), OpenOptions::python_shared()]
}
/// No further page can be allocated (SQLite raises the cap to what the file already holds).
fn fill(db: &Db) {
    db.query_row("PRAGMA max_page_count=1", [], |r| r.get::<_, i64>(0)).unwrap();
}
fn unfill(db: &Db) {
    db.query_row("PRAGMA max_page_count=1000000", [], |r| r.get::<_, i64>(0)).unwrap();
}

#[test]
fn a_full_store_says_so_keeps_every_committed_row_and_recovers_when_space_returns() {
    for opts in both_journal_modes() {
        let d = dir();
        let p = path(&d.path().join("q.sqlite"));
        let mut db = open_rw(&p, &opts).unwrap();
        create(&db);
        insert(&mut db, 0..60);
        fill(&db);
        let big = "x".repeat(64 * 1024);
        for attempt in 0..25 {
            let tx = db.immediate().unwrap();
            // Some rows that still fit come first: they must go with the transaction that failed.
            let error = (0..)
                .find_map(|i| {
                    let text = if i < 3 { "fits" } else { big.as_str() };
                    tx.execute("INSERT INTO t VALUES(?1, ?2)", rusqlite::params![1000 + attempt * 10 + i, text]).err()
                })
                .unwrap();
            let error = StoreError::from(error);
            assert!(matches!(error, StoreError::DiskFull), "{error:?}");
            assert_eq!(error.code(), "store_disk_full");
            drop(tx);
            // Readable while full, with nothing half-written.
            assert_eq!(rows(&db).unwrap(), expected(60));
        }
        assert!(sound(&db));
        // Another reader, still full.
        assert_eq!(verdict(p.as_path()).unwrap(), expected(60));
        // Space returns on the same connection.
        unfill(&db);
        insert(&mut db, 60..80);
        db.close().unwrap();
        // And after a restart.
        let mut db = open_rw(&p, &opts).unwrap();
        assert_eq!(rows(&db).unwrap(), expected(80));
        insert(&mut db, 80..90);
        assert_eq!(rows(&db).unwrap(), expected(90));
        assert!(sound(&db));
    }
}

#[test]
fn a_full_disk_inside_a_bounded_write_or_a_migration_undoes_all_of_it() {
    const BIG: Migration = Migration {
        version: 1,
        name: "big",
        sql: "CREATE TABLE m(b BLOB); INSERT INTO m VALUES(zeroblob(100000)); INSERT INTO m VALUES(zeroblob(100000));",
    };
    for opts in both_journal_modes() {
        let d = dir();
        let mut db = open_rw(&path(&d.path().join("q.sqlite")), &opts).unwrap();
        create(&db);
        insert(&mut db, 0..20);
        let spill: i64 = db.pragma_query_value(None, "cache_spill", |r| r.get(0)).unwrap();
        fill(&db);
        let budget = Capacity { cap: 1 << 30, reserve: 4096 };
        let refused = db.write_bounded(budget, |tx| {
            tx.execute("DELETE FROM t WHERE id < 10", [])?;
            tx.execute("INSERT INTO t VALUES(500, hex(zeroblob(100000)))", [])?;
            Ok(())
        });
        assert_eq!(refused.unwrap_err().code(), "store_disk_full");
        assert_eq!(migrate(&mut db, &[BIG], 1000.0).unwrap_err().code(), "store_disk_full");
        assert_eq!(rows(&db).unwrap(), expected(20), "the delete before the failure is undone too");
        let leftovers: i64 =
            db.query_row("SELECT count(*) FROM sqlite_schema WHERE name IN ('m', 'schema_version')", [], |r| r.get(0)).unwrap();
        assert_eq!(leftovers, 0);
        assert_eq!(db.pragma_query_value(None, "cache_spill", |r| r.get::<_, i64>(0)).unwrap(), spill);
        unfill(&db);
        assert_eq!(migrate(&mut db, &[BIG], 1000.0).unwrap(), [1]);
        assert_eq!(current_version(&db).unwrap(), 1);
        db.write_bounded(budget, |tx| Ok(tx.execute("INSERT INTO t VALUES(20, ?1)", [body(20)])?)).unwrap();
        assert_eq!(rows(&db).unwrap(), expected(21));
    }
}

#[test]
fn a_saturated_spool_refuses_by_name_stays_under_its_cap_and_loses_nothing_it_accepted() {
    for opts in both_journal_modes() {
        let d = dir();
        let p = path(&d.path().join("spool.sqlite"));
        let mut db = open_rw(&p, &opts).unwrap();
        create(&db);
        let budget = Capacity { cap: 2 * 1024 * 1024, reserve: 256 * 1024 };
        let (mut accepted, mut refused) = (0, 0);
        for _ in 0..3000 {
            match db.write_bounded(budget, |tx| {
                tx.execute("INSERT INTO t VALUES(?1, ?2)", rusqlite::params![accepted, body(accepted)])?;
                Ok(())
            }) {
                Ok(()) => accepted += 1,
                Err(e) => {
                    assert_eq!(e.code(), "store_capacity");
                    refused += 1;
                    if refused == 50 {
                        break;
                    }
                }
            }
            assert!(db.usage().unwrap().total() <= budget.cap - budget.reserve, "the reserve is never spent");
        }
        assert!(accepted > 100 && refused == 50, "{accepted} accepted, {refused} refused");
        assert_eq!(rows(&db).unwrap(), expected(accepted));
        db.close().unwrap();
        assert_eq!(verdict(p.as_path()).unwrap(), expected(accepted));
    }
}

// --- a crash in the middle of a write --------------------------------------------------------------

/// What a power cut leaves of a WAL store: 20 rows in the main file, 30 more (one commit each) only
/// in the log. Returns the two files' bytes.
fn crashed_wal() -> (Vec<u8>, Vec<u8>) {
    let d = dir();
    let p = path(&d.path().join("q.sqlite"));
    let mut db = open_rw(&p, &OpenOptions::rust_owned()).unwrap();
    create(&db);
    insert(&mut db, 0..20);
    db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0)).unwrap();
    db.query_row("PRAGMA wal_autocheckpoint=0", [], |r| r.get::<_, i64>(0)).unwrap();
    for id in 20..50 {
        insert(&mut db, id..id + 1);
    }
    let (main, wal) = (d.path().join("crash"), d.path().join("crash-log"));
    copy_live(p.as_path(), &main);
    copy_live(&p.companion("-wal"), &wal);
    (std::fs::read(main).unwrap(), std::fs::read(wal).unwrap())
}
fn put(p: &Path, data: &[u8]) {
    std::fs::write(p, data).unwrap();
    chmod(p, 0o600);
}
/// The store after a restart on these two files.
fn after_crash(main: &[u8], wal: &[u8]) -> Vec<(i64, String)> {
    let d = dir();
    let p = path(&d.path().join("q.sqlite"));
    put(p.as_path(), main);
    put(&p.companion("-wal"), wal);
    let mut db = open_rw(&p, &OpenOptions::rust_owned()).unwrap();
    assert!(sound(&db));
    let found = rows(&db).unwrap();
    // It is a working store, not only a readable one.
    let tx = db.immediate().unwrap();
    tx.execute("INSERT INTO t VALUES(9999, 'after')", []).unwrap();
    tx.commit().unwrap();
    found
}

#[test]
fn a_crash_with_a_whole_log_loses_nothing() {
    let (main, wal) = crashed_wal();
    assert_eq!(after_crash(&main, &[]), expected(20), "the log really holds the other 30");
    assert_eq!(after_crash(&main, &wal), expected(50));
}

#[test]
fn a_torn_log_gives_back_whole_commits_in_order_and_never_less_than_the_main_file() {
    let (main, wal) = crashed_wal();
    let frame = 4096 + 24;
    assert_eq!((wal.len() - 32) % frame, 0);
    let mut last = 20;
    for k in 0..=(wal.len() - 32) / frame {
        for extra in [0, 1, 24, 2000] {
            let cut = (32 + k * frame + extra).min(wal.len());
            let found = after_crash(&main, &wal[..cut]);
            let n = found.len() as i64;
            assert_eq!(found, expected(n), "cut at {cut}");
            assert!(n >= last, "a longer log never gives less: {n} after {last}");
            last = n;
        }
    }
    assert_eq!(last, 50);
    for cut in [1, 16, 31] {
        assert_eq!(after_crash(&main, &wal[..cut]), expected(20));
    }
}

#[test]
fn a_damaged_log_never_gives_a_torn_or_invented_row() {
    let (main, wal) = crashed_wal();
    // The log's header, frame headers and page data; every 997th byte (a prime, so all offsets).
    let points: Vec<usize> = (0..56).chain((56..wal.len()).step_by(997)).collect();
    for at in points {
        let mut bad = wal.clone();
        bad[at] ^= 0x41;
        let found = after_crash(&main, &bad);
        let n = found.len() as i64;
        assert!((20..=50).contains(&n), "byte {at}: {n} rows");
        assert_eq!(found, expected(n), "byte {at}");
    }
    // A log of another store, and one of noise.
    for noise in [vec![0u8; 8192], vec![0xff; 8192], main.clone()] {
        assert_eq!(after_crash(&main, &noise), expected(20));
    }
}

#[test]
fn a_crash_in_a_rollback_journal_transaction_is_undone_on_restart() {
    let d = dir();
    let p = path(&d.path().join("q.sqlite"));
    let mut db = open_rw(&p, &OpenOptions::python_shared()).unwrap();
    create(&db);
    insert(&mut db, 0..800);
    // A cache so small that changed pages reach the main file before the commit.
    db.pragma_update(None, "cache_size", 4).unwrap();
    let before = d.path().join("before");
    copy_live(p.as_path(), &before);
    let (main, journal) = (d.path().join("crash.sqlite"), d.path().join("crash.sqlite-journal"));
    let tx = db.immediate().unwrap();
    tx.execute("UPDATE t SET body = 'half-written'", []).unwrap();
    copy_live(p.as_path(), &main);
    copy_live(&p.companion("-journal"), &journal);
    drop(tx);
    assert_ne!(std::fs::read(&main).unwrap(), std::fs::read(&before).unwrap(), "the crash left changed pages behind");
    let db = open_rw(&path(&main), &OpenOptions::python_shared()).unwrap();
    assert!(sound(&db));
    assert_eq!(rows(&db).unwrap(), expected(800));
    assert!(!journal.exists());
}

#[test]
fn an_empty_or_missing_main_file_beside_a_log_is_refused_and_the_log_survives_untouched() {
    let (main, wal) = crashed_wal();
    let creating = OpenOptions { create: Create::IfMissing, ..OpenOptions::rust_owned() };
    for (empty, suffix) in [(true, "-wal"), (false, "-wal"), (false, "-journal")] {
        let d = dir();
        let p = path(&d.path().join("q.sqlite"));
        if empty {
            put(p.as_path(), b"");
        }
        put(&p.companion(suffix), &wal);
        let before = inventory(d.path());
        for opts in [&creating, &OpenOptions::python_shared()] {
            assert_eq!(open_rw(&p, opts).unwrap_err().code(), "companion_file_permissions", "{empty} {suffix}");
        }
        let reading = open_ro(&p, &OpenOptions::read_only()).unwrap_err().code();
        assert_eq!(reading, if empty { "companion_file_permissions" } else { "db_missing" });
        assert_eq!(inventory(d.path()), before, "nothing was created, emptied or removed");
        if suffix == "-wal" {
            // So putting the main file back still recovers every committed row.
            put(p.as_path(), &main);
            assert_eq!(rows(&open_rw(&p, &OpenOptions::rust_owned()).unwrap()).unwrap(), expected(50));
        }
    }
}

// --- damaged files ---------------------------------------------------------------------------------

/// A cleanly closed store of 200 rows.
fn closed() -> Vec<u8> {
    let d = dir();
    let p = path(&d.path().join("q.sqlite"));
    let mut db = open_rw(&p, &OpenOptions::rust_owned()).unwrap();
    create(&db);
    insert(&mut db, 0..200);
    db.close().unwrap();
    assert!(!p.companion("-wal").exists());
    std::fs::read(p.as_path()).unwrap()
}
fn verdict_of(data: &[u8]) -> Result<Vec<(i64, String)>, String> {
    let d = dir();
    let p = d.path().join("q.sqlite");
    put(&p, data);
    let seen = verdict(&p);
    assert_eq!(std::fs::read(&p).unwrap(), data, "reading damage does not change it");
    seen
}

#[test]
fn every_damaged_page_and_every_shortened_file_is_detected() {
    let good = closed();
    assert_eq!(verdict_of(&good).unwrap(), expected(200));
    let pages = good.len() / 4096;
    assert!(pages > 10 && good.len().is_multiple_of(4096));
    for page in 0..pages {
        for fill in [0x00, 0xa5, 0xff] {
            let mut bad = good.clone();
            bad[page * 4096..(page + 1) * 4096].fill(fill);
            assert!(verdict_of(&bad).is_err(), "page {page} filled with {fill:#x}");
        }
        // Cut at the page, and inside it.
        for cut in [page * 4096, page * 4096 + 100] {
            assert!(verdict_of(&good[..cut]).is_err(), "cut at {cut}");
        }
    }
    // The magic, the page size, the format a reader needs and the schema format.
    for at in [0, 15, 16, 19, 47] {
        let mut bad = good.clone();
        bad[at] = 0xee;
        assert!(verdict_of(&bad).is_err(), "header byte {at}");
    }
    // An unknown format for writers leaves the rows readable; it must not let anything be written.
    let mut newer = good.clone();
    newer[18] = 0xee;
    assert_eq!(verdict_of(&newer).unwrap(), expected(200));
    let d = dir();
    let p = path(&d.path().join("q.sqlite"));
    put(p.as_path(), &newer);
    let wrote = open_rw(&p, &OpenOptions::rust_owned()).and_then(|db| Ok(db.execute("DELETE FROM t", [])?));
    assert!(wrote.is_err(), "{wrote:?}");
    assert_eq!(std::fs::read(p.as_path()).unwrap(), newer);
}

#[test]
fn a_writer_refuses_a_file_that_is_not_a_database_and_leaves_it_as_it_is() {
    for data in [vec![0xa5u8; 8192], b"not a database, but somebody's evidence\n".repeat(40), vec![0u8; 4096]] {
        let d = dir();
        let p = path(&d.path().join("q.sqlite"));
        put(p.as_path(), &data);
        assert_eq!(open_rw(&p, &OpenOptions::rust_owned()).unwrap_err().code(), "sqlite_error");
        assert_eq!(std::fs::read(p.as_path()).unwrap(), data);
    }
}

// --- something else where the database should be --------------------------------------------------

/// `kind` put at `p`; a link points at (or shares) `victim`, a good database elsewhere.
fn substitute(kind: &str, p: &Path, victim: &Path) {
    match kind {
        "symlink" => symlink(victim, p).unwrap(),
        "dangling symlink" => symlink(victim.with_file_name("nothing"), p).unwrap(),
        "symlink loop" => symlink(p, p).unwrap(),
        "hard link" => std::fs::hard_link(victim, p).unwrap(),
        "fifo" => fifo(p),
        "socket" => drop(std::os::unix::net::UnixListener::bind(p).unwrap()),
        "directory" => std::fs::create_dir(p).unwrap(),
        mode => {
            std::fs::copy(victim, p).unwrap();
            chmod(p, u32::from_str_radix(mode, 8).unwrap());
        }
    }
    if matches!(kind, "fifo" | "socket") {
        chmod(p, 0o600);
    }
}
const LOOSE: [&str; 8] = ["0644", "0755", "0640", "0604", "0660", "0666", "0777", "4600"];

fn refusal(p: PathBuf, write: bool, what: &str) -> &'static str {
    in_time(what, move || {
        let p = DbPath::new(&p).unwrap();
        let opened = if write { open_rw(&p, &OpenOptions::rust_owned()) } else { open_ro(&p, &OpenOptions::read_only()) };
        opened.map(drop).err().map_or("opened", |e| e.code())
    })
}

#[test]
fn a_substituted_database_is_refused_by_name_without_hanging_or_touching_the_victim() {
    let kinds = [
        ("symlink", "symbolic_path_refused"),
        ("dangling symlink", "symbolic_path_refused"),
        ("symlink loop", "symbolic_path_refused"),
        ("hard link", "file_hard_linked"),
        ("fifo", "not_regular_file"),
        ("socket", "not_regular_file"),
        ("directory", "not_regular_file"),
    ];
    let loose = LOOSE.map(|mode| (mode, "file_permissions"));
    for (kind, code) in kinds.into_iter().chain(loose) {
        let (d, elsewhere) = (dir(), dir());
        let victim = elsewhere.path().join("victim.sqlite");
        put(&victim, &closed());
        let p = d.path().join("q.sqlite");
        substitute(kind, &p, &victim);
        let before = (inventory(d.path()), inventory(elsewhere.path()));
        for write in [true, false] {
            assert_eq!(refusal(p.clone(), write, kind), code, "{kind}, write {write}");
        }
        assert_eq!((inventory(d.path()), inventory(elsewhere.path())), before, "{kind}");
    }
    // A writer takes 0600 only; a reader also takes a sealed 0400 copy.
    let d = dir();
    let p = d.path().join("q.sqlite");
    put(&p, &closed());
    chmod(&p, 0o400);
    assert_eq!(refusal(p, true, "0400"), "file_permissions");
}

#[test]
fn a_substituted_companion_is_refused_without_hanging_or_touching_the_victim() {
    let good = closed();
    for suffix in ["-wal", "-shm", "-journal"] {
        let kinds = ["symlink", "dangling symlink", "hard link", "fifo", "socket", "directory"];
        for kind in kinds.into_iter().chain(LOOSE) {
            let (d, elsewhere) = (dir(), dir());
            let victim = elsewhere.path().join("victim");
            put(&victim, b"somebody's evidence");
            let p = d.path().join("q.sqlite");
            put(&p, &good);
            substitute(kind, &path(&p).companion(suffix), &victim);
            let before = (inventory(d.path()), inventory(elsewhere.path()));
            for write in [true, false] {
                let what = format!("{kind} at {suffix}, write {write}");
                assert_eq!(refusal(p.clone(), write, &what), "companion_file_permissions", "{what}");
            }
            assert_eq!((inventory(d.path()), inventory(elsewhere.path())), before, "{kind} at {suffix}");
        }
    }
}

#[test]
fn a_loose_or_linked_parent_directory_is_refused_and_nothing_is_created_in_it() {
    for mode in [0o755, 0o750, 0o770, 0o777, 0o1777, 0o701] {
        let d = dir();
        chmod(d.path(), mode);
        for write in [true, false] {
            assert_eq!(refusal(d.path().join("q.sqlite"), write, "parent"), "directory_permissions", "{mode:o}");
        }
        assert!(inventory(d.path()).is_empty());
    }
    let (d, real) = (dir(), dir());
    let link = d.path().join("link");
    symlink(real.path(), &link).unwrap();
    assert!(DbPath::new(link.join("q.sqlite")).and_then(|p| open_rw(&p, &OpenOptions::rust_owned())).is_err());
    assert!(inventory(real.path()).is_empty());
}

#[test]
fn private_file_helpers_refuse_substitutes_without_hanging() {
    type Helper = (&'static str, fn(&Path) -> Result<(), StoreError>);
    let helpers: [Helper; 5] = [
        ("read", |p| sfs::read_private_file_bounded(p, 1 << 20, ModeRule::OwnerOnly).map(drop)),
        ("config", |p| sfs::read_trusted_config(p, 1 << 20).map(drop)),
        ("replace", |p| sfs::write_private_file_atomic(p, b"new")),
        ("append", |p| sfs::open_private_append(p).map(drop)),
        ("create", |p| sfs::create_new_leased(p).map(drop)),
    ];
    for (name, helper) in helpers {
        for kind in ["symlink", "dangling symlink", "hard link", "fifo", "socket", "directory", "0666", "0622"] {
            let (d, elsewhere) = (dir(), dir());
            let victim = elsewhere.path().join("victim");
            put(&victim, b"somebody's evidence");
            let p = d.path().join("state.json");
            substitute(kind, &p, &victim);
            let before = (inventory(d.path()), inventory(elsewhere.path()));
            let what = format!("{name} of a {kind}");
            let outcome = in_time(&what, move || helper(&p).map_err(|e| e.code()));
            assert!(outcome.is_err(), "{what} was accepted");
            assert_eq!((inventory(d.path()), inventory(elsewhere.path())), before, "{what}");
        }
    }
    // A file that is larger than it said is never read past its bound.
    let d = dir();
    let p = d.path().join("state.json");
    put(&p, &vec![b'x'; 5000]);
    assert_eq!(sfs::read_private_file_bounded(&p, 4999, ModeRule::OwnerOnly).unwrap_err().code(), "file_too_large");
}
