//! Opening rules, pragmas, budgets, migrations and private-file helpers.

use proptest::prelude::*;
use spud_store::fs::{self, ModeRule};
use spud_store::migrate::{self, Migration, migrate};
use spud_store::{Create, DbPath, JournalMode, OpenOptions, open_ro, open_rw};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

/// A private (0700) temporary directory. `tempfile::tempdir()` creates 0755
/// directories, which spud-store correctly refuses as database parents.
fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().expect("tempdir")
}


fn tmp() -> tempfile::TempDir {
    private_tempdir()
}

fn mode_of(p: &std::path::Path) -> u32 {
    std::fs::symlink_metadata(p).expect("stat").mode() & 0o7777
}

#[test]
fn new_database_is_created_owner_only_before_sqlite_opens_it() {
    let d = tmp();
    let path = DbPath::new(d.path().join("new.sqlite")).expect("path");
    let db = open_rw(&path, &OpenOptions::rust_owned()).expect("open");
    let meta = std::fs::symlink_metadata(path.as_path()).expect("stat");
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), fs::current_uid());
    assert_eq!(db.inode(), (meta.dev(), meta.ino()));
    let jm: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0)).expect("jm");
    assert_eq!(jm, "wal");
    let fk: i64 = db.query_row("PRAGMA foreign_keys", [], |r| r.get(0)).expect("fk");
    assert_eq!(fk, 1);
    let sync: i64 = db.query_row("PRAGMA synchronous", [], |r| r.get(0)).expect("sync");
    assert_eq!(sync, 2, "FULL");
    let bt: i64 = db.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).expect("busy");
    assert_eq!(bt, 3000);
    drop(db);
    for companion in ["-wal", "-shm"] {
        if let Ok(m) = std::fs::symlink_metadata(path.companion(companion)) {
            assert_eq!(m.mode() & 0o077, 0, "{companion} inherits owner-only mode");
        }
    }
}

#[test]
fn restrictive_umask_still_yields_0600() {
    // Simulated: pre-create via helper then verify exact mode (umask is process-global,
    // so we only assert the helper's postcondition here).
    let d = tmp();
    let p = d.path().join("state");
    fs::create_private_file_excl(&p).expect("create");
    assert_eq!(mode_of(&p), 0o600);
    assert!(fs::create_private_file_excl(&p).is_err(), "O_EXCL never opens an existing file");
}

#[test]
fn python_shared_profile_keeps_rollback_journal_and_python_pragmas() {
    let d = tmp();
    let path = DbPath::new(d.path().join("queue.sqlite")).expect("path");
    let db = open_rw(&path, &OpenOptions::python_shared()).expect("open");
    let jm: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0)).expect("jm");
    assert_eq!(jm, "delete");
    let fk: i64 = db.query_row("PRAGMA foreign_keys", [], |r| r.get(0)).expect("fk");
    assert_eq!(fk, 0);
    drop(db);
    // Preserve leaves an existing mode alone.
    let keep = OpenOptions { journal_mode: JournalMode::Preserve, ..OpenOptions::rust_owned() };
    let db = open_rw(&path, &keep).expect("reopen");
    let jm: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0)).expect("jm");
    assert_eq!(jm, "delete");
}

#[test]
fn hardening_pragmas_are_in_force() {
    let d = tmp();
    let path = DbPath::new(d.path().join("h.sqlite")).expect("path");
    let db = open_rw(&path, &OpenOptions::rust_owned()).expect("open");
    // Double-quoted string literals are disabled (DQS off): "x" is an identifier.
    db.execute_batch("CREATE TABLE t(a TEXT);").expect("create");
    assert!(db.execute("INSERT INTO t VALUES (\"x\")", []).is_err(), "DQS must be off");
    // Defensive mode refuses writable_schema tricks.
    let _ = db.execute_batch("PRAGMA writable_schema=ON;");
    assert!(db.execute("UPDATE sqlite_schema SET sql='x' WHERE name='t'", []).is_err());
    let mm: i64 = db.query_row("PRAGMA mmap_size", [], |r| r.get(0)).expect("mmap");
    assert_eq!(mm, 0);
}

#[test]
fn existing_files_are_checked_with_lstat_rules() {
    let d = tmp();
    let real = d.path().join("real.sqlite");
    let real_db = DbPath::new(&real).expect("path");
    drop(open_rw(&real_db, &OpenOptions::rust_owned()).expect("create"));

    // Symlink at the database path.
    let link = DbPath::new(d.path().join("link.sqlite")).expect("path");
    symlink(&real, link.as_path()).expect("symlink");
    assert_eq!(open_rw(&link, &OpenOptions::rust_owned()).unwrap_err().code(), "symbolic_path_refused");
    assert_eq!(open_ro(&link, &OpenOptions::read_only()).unwrap_err().code(), "symbolic_path_refused");

    // Hard link.
    let hard = DbPath::new(d.path().join("hard.sqlite")).expect("path");
    std::fs::hard_link(&real, hard.as_path()).expect("hardlink");
    assert_eq!(open_rw(&hard, &OpenOptions::rust_owned()).unwrap_err().code(), "file_hard_linked");
    std::fs::remove_file(hard.as_path()).expect("rm");

    // Group-readable.
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    assert_eq!(open_rw(&real_db, &OpenOptions::rust_owned()).unwrap_err().code(), "file_permissions");
    // Read-only accepts 0400 but not 0640.
    assert_eq!(open_ro(&real_db, &OpenOptions::read_only()).unwrap_err().code(), "file_permissions");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o400)).expect("chmod");
    assert_eq!(open_rw(&real_db, &OpenOptions::rust_owned()).unwrap_err().code(), "file_permissions");
    open_ro(&real_db, &OpenOptions::read_only()).expect("0400 read-only ok");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    // Not a regular file.
    let dir_db = DbPath::new(d.path().join("adir")).expect("path");
    std::fs::create_dir(dir_db.as_path()).expect("mkdir");
    assert_eq!(open_rw(&dir_db, &OpenOptions::rust_owned()).unwrap_err().code(), "not_regular_file");

    // Missing with Create::Never.
    let missing = DbPath::new(d.path().join("missing.sqlite")).expect("path");
    let never = OpenOptions { create: Create::Never, ..OpenOptions::rust_owned() };
    assert_eq!(open_rw(&missing, &never).unwrap_err().code(), "db_missing");
    assert_eq!(open_ro(&missing, &OpenOptions::read_only()).unwrap_err().code(), "db_missing");
    assert!(std::fs::symlink_metadata(missing.as_path()).is_err(), "nothing was created");
}

#[test]
fn unsafe_companions_are_refused() {
    let d = tmp();
    let path = DbPath::new(d.path().join("c.sqlite")).expect("path");
    drop(open_rw(&path, &OpenOptions::python_shared()).expect("create"));
    let target = d.path().join("elsewhere");
    std::fs::write(&target, b"").expect("write");
    symlink(&target, path.companion("-journal")).expect("symlink");
    assert_eq!(open_rw(&path, &OpenOptions::python_shared()).unwrap_err().code(), "companion_file_permissions");
}

#[test]
fn parent_directory_must_be_private() {
    let d = tmp();
    let shared = d.path().join("shared");
    std::fs::create_dir(&shared).expect("mkdir");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o750)).expect("chmod");
    let path = DbPath::new(shared.join("x.sqlite")).expect("path");
    assert_eq!(open_rw(&path, &OpenOptions::rust_owned()).unwrap_err().code(), "directory_permissions");
    // Symlinked parent directory.
    let private = d.path().join("private");
    std::fs::create_dir(&private).expect("mkdir");
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let linked = d.path().join("linked");
    symlink(&private, &linked).expect("symlink");
    let path = DbPath::new(linked.join("x.sqlite")).expect("path");
    assert_eq!(open_rw(&path, &OpenOptions::rust_owned()).unwrap_err().code(), "symbolic_path_refused");
    // create_parent_dirs makes 0700 directories.
    let nested = DbPath::new(d.path().join("a/b/c.sqlite")).expect("path");
    let o = OpenOptions { create_parent_dirs: true, ..OpenOptions::rust_owned() };
    drop(open_rw(&nested, &o).expect("nested"));
    assert_eq!(mode_of(&d.path().join("a/b")), 0o700);
}

#[test]
fn db_paths_are_validated() {
    for bad in ["relative.sqlite", "/tmp/../etc/x.sqlite", "/tmp/./x.sqlite", "/tmp//x.sqlite", "/", "/tmp/dir/", "file:x.sqlite", "/tmp/x\0y"] {
        assert!(DbPath::new(bad).is_err(), "{bad}");
    }
    let ok = DbPath::new("/var/lib/spudguard/queue.sqlite").expect("ok");
    assert_eq!(ok.companion("-wal").to_str(), Some("/var/lib/spudguard/queue.sqlite-wal"));
}

proptest! {
    #[test]
    fn db_path_validation_never_panics(s in "\\PC{0,64}") {
        let _ = DbPath::new(&s);
    }
}

#[test]
fn read_only_handles_cannot_write() {
    let d = tmp();
    let path = DbPath::new(d.path().join("r.sqlite")).expect("path");
    let db = open_rw(&path, &OpenOptions::rust_owned()).expect("open");
    db.execute_batch("CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (1);").expect("seed");
    let ro = open_ro(&path, &OpenOptions::read_only()).expect("ro");
    assert!(ro.is_read_only());
    assert!(ro.execute("INSERT INTO t VALUES (2)", []).is_err());
    let n: i64 = ro.query_row("SELECT count(*) FROM t", [], |r| r.get(0)).expect("count");
    assert_eq!(n, 1);
    let mut ro = ro;
    assert_eq!(migrate(&mut ro, &[Migration { version: 1, name: "x", sql: "SELECT 1;" }], 0.0).unwrap_err().code(), "read_only_connection");
}

#[test]
fn byte_budget_is_enforced() {
    let d = tmp();
    let path = DbPath::new(d.path().join("b.sqlite")).expect("path");
    let o = OpenOptions { max_bytes: Some(64 * 1024), journal_mode: JournalMode::Delete, ..OpenOptions::rust_owned() };
    let db = open_rw(&path, &o).expect("open");
    let cap: i64 = db.query_row("PRAGMA max_page_count", [], |r| r.get(0)).expect("cap");
    assert_eq!(cap, 16);
    db.execute_batch("CREATE TABLE t(x BLOB);").expect("create");
    let big = vec![0u8; 200 * 1024];
    let err = db.execute("INSERT INTO t VALUES (?1)", [&big]).expect_err("full");
    assert!(err.to_string().contains("full"), "{err}");
    drop(db);
    // Reopening with a smaller budget than the current size is refused.
    let tiny = OpenOptions { max_bytes: Some(8 * 4096), ..o.clone() };
    drop(open_rw(&path, &tiny).expect("fits"));
    let o2 = OpenOptions { max_bytes: Some(1024), ..o };
    assert_eq!(open_rw(&path, &o2).unwrap_err().code(), "store_budget");
}

const M1: Migration = Migration { version: 1, name: "init", sql: "CREATE TABLE a(x INTEGER NOT NULL);" };
const M2: Migration = Migration { version: 2, name: "add_b", sql: "CREATE TABLE b(y TEXT); INSERT INTO a VALUES (1);" };

#[test]
fn migrations_apply_once_and_record_digests() {
    let d = tmp();
    let path = DbPath::new(d.path().join("m.sqlite")).expect("path");
    let mut db = open_rw(&path, &OpenOptions::rust_owned()).expect("open");
    assert_eq!(migrate::current_version(&db).expect("v"), 0);
    assert_eq!(migrate(&mut db, &[M1], 10.0).expect("m1"), vec![1]);
    assert_eq!(migrate(&mut db, &[M1, M2], 11.0).expect("m2"), vec![2]);
    assert!(migrate(&mut db, &[M1, M2], 12.0).expect("noop").is_empty());
    assert_eq!(migrate::current_version(&db).expect("v"), 2);
    let uv: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0)).expect("uv");
    assert_eq!(uv, 2);
    let sha: String = db.query_row("SELECT sha256 FROM schema_version WHERE version=2", [], |r| r.get(0)).expect("sha");
    assert_eq!(sha, M2.sha256());
    // An edited migration is detected.
    let edited = Migration { sql: "CREATE TABLE b(y TEXT, z TEXT);", ..M2 };
    assert_eq!(migrate(&mut db, &[M1, edited], 13.0).unwrap_err().code(), "migration_mismatch");
    // A binary that knows fewer migrations refuses.
    assert_eq!(migrate(&mut db, &[M1], 14.0).unwrap_err().code(), "schema_too_new");
    // Bad lists.
    assert_eq!(migrate(&mut db, &[M2], 15.0).unwrap_err().code(), "migration_list");
    let bad_name = Migration { name: "Bad Name", ..M1 };
    assert_eq!(migrate(&mut db, &[bad_name], 15.0).unwrap_err().code(), "migration_list");
}

#[test]
fn failed_migration_rolls_back_completely() {
    let d = tmp();
    let path = DbPath::new(d.path().join("f.sqlite")).expect("path");
    let mut db = open_rw(&path, &OpenOptions::rust_owned()).expect("open");
    let broken = Migration { version: 2, name: "broken", sql: "CREATE TABLE c(z INTEGER); INSERT INTO nope VALUES (1);" };
    assert!(migrate(&mut db, &[M1, broken], 1.0).is_err());
    assert_eq!(migrate::current_version(&db).expect("v"), 0);
    let tables: i64 = db.query_row("SELECT count(*) FROM sqlite_schema WHERE name IN ('a','c')", [], |r| r.get(0)).expect("tables");
    assert_eq!(tables, 0, "nothing from the failed batch remains");
}

#[test]
fn private_file_helpers() {
    let d = tmp();
    let p = d.path().join("receipt.json");
    fs::write_private_file_atomic(&p, b"{\"a\":1}").expect("write");
    assert_eq!(mode_of(&p), 0o600);
    fs::write_private_file_atomic(&p, b"{\"a\":2}").expect("replace");
    assert_eq!(fs::read_private_file_bounded(&p, 64, ModeRule::ExactlyOwnerRw).expect("read"), b"{\"a\":2}");
    assert_eq!(fs::read_private_file_bounded(&p, 3, ModeRule::ExactlyOwnerRw).unwrap_err().code(), "file_too_large");
    let leftovers: Vec<_> = std::fs::read_dir(d.path()).expect("ls").filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp-")).collect();
    assert!(leftovers.is_empty());
    let link = d.path().join("link.json");
    symlink(&p, &link).expect("symlink");
    assert_eq!(fs::read_private_file_bounded(&link, 64, ModeRule::OwnerOnly).unwrap_err().code(), "symbolic_path_refused");
    let mut f = fs::open_private_append(&d.path().join("nonces")).expect("append");
    use std::io::Write;
    f.write_all(b"n1\n").expect("append write");
    fs::sync_dir(d.path()).expect("sync dir");
    fs::ensure_private_dir(&d.path().join("x/y")).expect("dirs");
    assert_eq!(mode_of(&d.path().join("x")), 0o700);
}

#[test]
fn attach_creates_cold_database_exclusively_and_detaches() {
    let d = tmp();
    let hot = DbPath::new(d.path().join("hot.sqlite")).expect("hot");
    let cold = DbPath::new(d.path().join("cold.sqlite")).expect("cold");
    let mut db = open_rw(&hot, &OpenOptions::python_shared()).expect("hot");
    db.attach(&cold, "cold", &OpenOptions::python_shared()).expect("attach");
    assert_eq!(mode_of(cold.as_path()), 0o600);
    db.execute_batch("CREATE TABLE cold.events(id TEXT PRIMARY KEY); INSERT INTO cold.events VALUES ('x');").expect("cold write");
    let jm: String = db.query_row("PRAGMA cold.journal_mode", [], |r| r.get(0)).expect("jm");
    assert_eq!(jm, "delete");
    assert_eq!(db.attach(&cold, "cold", &OpenOptions::python_shared()).unwrap_err().code(), "invalid_alias");
    db.detach("cold").expect("detach");
    assert_eq!(db.attach(&cold, "main", &OpenOptions::python_shared()).unwrap_err().code(), "invalid_alias");
    db.close().expect("close");
}

#[test]
fn trusted_config_reader_rules() {
    let d = tmp();
    let cfg = d.path().join("notify.toml");
    std::fs::write(&cfg, b"topic = \"x\"\n").expect("write");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let (bytes, sha) = fs::read_trusted_config(&cfg, 1024).expect("read");
    assert_eq!(bytes, b"topic = \"x\"\n");
    assert_eq!(sha.len(), 64);
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o664)).expect("chmod");
    assert_eq!(fs::read_trusted_config(&cfg, 1024).unwrap_err().code(), "file_permissions");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(fs::read_trusted_config(&cfg, 4).unwrap_err().code(), "file_too_large");
    let link = d.path().join("link.toml");
    symlink(&cfg, &link).expect("symlink");
    assert_eq!(fs::read_trusted_config(&link, 1024).unwrap_err().code(), "symbolic_path_refused");
}

#[test]
fn oversized_busy_timeout_saturates_instead_of_panicking() {
    // rusqlite panics ("too big") above i32::MAX milliseconds; spud-store must not.
    let d = tmp();
    let path = DbPath::new(d.path().join("wait.sqlite")).expect("path");
    let opts = OpenOptions { busy_timeout: std::time::Duration::MAX, ..OpenOptions::rust_owned() };
    let db = open_rw(&path, &opts).expect("open");
    let ms: i64 = db.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).expect("pragma");
    assert_eq!(ms, i64::from(i32::MAX));
    drop(db);
    let ro = open_ro(&path, &OpenOptions { busy_timeout: std::time::Duration::MAX, ..OpenOptions::read_only() }).expect("ro");
    let ms: i64 = ro.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).expect("pragma");
    assert_eq!(ms, i64::from(i32::MAX));
}

#[test]
fn up_to_date_migrate_writes_nothing() {
    for options in [OpenOptions::rust_owned(), OpenOptions::python_shared()] {
        let d = tmp();
        let path = DbPath::new(d.path().join("m.sqlite")).expect("path");
        let mut db = open_rw(&path, &options).expect("open");
        migrate(&mut db, &[M1], 10.0).expect("first");
        let reader = open_ro(&path, &OpenOptions::read_only()).expect("reader");
        let version = || reader.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0)).expect("data_version");
        let before = version();
        assert!(migrate(&mut db, &[M1], 11.0).expect("no-op").is_empty());
        assert_eq!(version(), before, "an up-to-date migrate must not commit a write");
        // A missing mirror is still repaired.
        db.pragma_update(None, "user_version", 0).expect("reset");
        migrate(&mut db, &[M1], 13.0).expect("repair");
        assert_eq!(db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)).expect("uv"), 1);
    }
}
