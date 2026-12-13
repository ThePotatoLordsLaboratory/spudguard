use spud_store::{DbPath, OpenOptions, StoreError, capacity::Capacity};
use std::os::unix::fs::PermissionsExt;
fn fixture() -> (tempfile::TempDir, spud_store::Db) {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let db = spud_store::open_rw(&DbPath::new(dir.path().join("store.sqlite")).unwrap(), &OpenOptions::rust_owned()).unwrap();
    db.execute_batch("CREATE TABLE evidence(id INTEGER PRIMARY KEY, body BLOB); CREATE INDEX body_index ON evidence(body); INSERT INTO evidence VALUES(1,'committed');").unwrap();
    (dir, db)
}
#[test]
fn cap_rolls_back_new_evidence_preserves_committed_and_counts_wal_and_indexes() {
    let (_dir, mut db) = fixture();
    let before = db.usage().unwrap();
    assert!(before.companions > 0);
    let cap = Capacity { cap: before.total() + 4096, reserve: 4096 };
    let error = db.write_bounded(cap, |tx| { tx.execute("INSERT INTO evidence VALUES(2,zeroblob(8000))", [])?; Ok(()) }).unwrap_err();
    assert_eq!(error.code(), "store_capacity");
    assert_eq!(db.query_row("SELECT count(*) FROM evidence", [], |r| r.get::<_, u32>(0)).unwrap(), 1);
    assert_eq!(db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)).unwrap(), "ok");
    let cap = Capacity { cap: 8*1024*1024, reserve: 65536 };
    db.write_bounded(cap, |tx| { tx.execute("INSERT INTO evidence VALUES(2,zeroblob(8000))", [])?; Ok(()) }).unwrap();
    let after = db.usage().unwrap();
    assert!(after.total() > before.total());
    assert_eq!(after.fill_seconds(cap, after.total()-before.total(), 60), Some((cap.cap-cap.reserve-after.total())*60/(after.total()-before.total())));
    assert_eq!(after.fill_seconds(cap, 0, 60), None);
}
#[test]
fn injected_enospc_rolls_back_and_survives_restart() {
    let (dir, mut db) = fixture();
    let error = db.write_bounded(Capacity { cap: 8*1024*1024, reserve: 65536 }, |tx| {
        tx.execute("INSERT INTO evidence VALUES(2,'uncommitted')", [])?;
        // Inject ENOSPC after writes but before durable commit.
        Err::<(), _>(StoreError::from(std::io::Error::from_raw_os_error(nix::libc::ENOSPC)))
    }).unwrap_err();
    assert_eq!(error.code(), "store_disk_full");
    drop(db);
    let db = spud_store::open_rw(&DbPath::new(dir.path().join("store.sqlite")).unwrap(), &OpenOptions::rust_owned()).unwrap();
    assert_eq!(db.query_row("SELECT body FROM evidence", [], |r| r.get::<_, String>(0)).unwrap(), "committed");
    assert_eq!(db.query_row("SELECT count(*) FROM evidence", [], |r| r.get::<_, u32>(0)).unwrap(), 1);
    assert_eq!(db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)).unwrap(), "ok");
}
#[test]
fn sqlite_page_exhaustion_is_visible_and_preserves_prior_commit() {
    let (_dir, db) = fixture();
    let pages: i64 = db.pragma_query_value(None, "page_count", |r| r.get(0)).unwrap();
    db.pragma_update(None, "max_page_count", pages).unwrap();
    let e = db.execute("INSERT INTO evidence VALUES(2,zeroblob(100000))", []).unwrap_err();
    assert_eq!(StoreError::from(e).code(), "store_disk_full");
    assert_eq!(db.query_row("SELECT count(*) FROM evidence", [], |r| r.get::<_, u32>(0)).unwrap(), 1);
}
