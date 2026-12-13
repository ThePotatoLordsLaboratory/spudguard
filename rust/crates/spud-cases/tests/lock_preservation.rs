#![forbid(unsafe_code)]
use spud_store::{DbPath, OpenOptions};
use std::{path::Path, process::Command, time::Duration};
const PROBE: &str = "SPUD_CASES_FIXTURE_LOCK";
#[test]
fn external_writer_probe() {
    let Some(path) = std::env::var_os(PROBE) else { return };
    let db = spud_store::open_rw(
        &DbPath::new(Path::new(&path)).unwrap(),
        &OpenOptions { busy_timeout: Duration::ZERO, ..OpenOptions::python_shared() },
    )
    .unwrap();
    if db.execute_batch("BEGIN IMMEDIATE").is_ok() {
        db.execute_batch("ROLLBACK").unwrap();
        println!("PROBE=acquired");
    } else {
        println!("PROBE=blocked");
    }
}
fn blocked(path: &Path) -> bool {
    let out = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env(PROBE, path)
        .args(["external_writer_probe", "--exact", "--nocapture"])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().contains("PROBE=blocked")
}
#[test]
fn test_readonly_queue_does_not_release_existing_sqlite_writer_lock() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let p = d.path().join("queue.sqlite");
    let db = spud_store::open_rw(&DbPath::new(&p).unwrap(), &OpenOptions::python_shared()).unwrap();
    db.execute_batch("CREATE TABLE events(id TEXT);BEGIN IMMEDIATE").unwrap();
    assert!(blocked(&p));
    let reader = spud_cases::ReadOnlyQueue::open(&p, false).unwrap();
    assert!(blocked(&p));
    drop(reader);
    assert!(blocked(&p));
    db.execute_batch("ROLLBACK").unwrap();
    assert!(!blocked(&p));
}
