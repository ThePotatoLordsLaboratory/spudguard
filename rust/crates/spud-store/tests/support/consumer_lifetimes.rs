// Shared adversarial test code only. Included by file-I/O consumer unit tests.
use spud_store::{DbPath, OpenOptions, open_rw};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

#[test]
fn independent_writer_probe() {
    let Ok(path) = std::env::var("SPUD_CONSUMER_WRITER_PROBE") else { return };
    let c = spud_store::rusqlite::Connection::open_with_flags(
        path,
        spud_store::rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .unwrap();
    c.busy_timeout(Duration::ZERO).unwrap();
    match c.execute_batch("BEGIN EXCLUSIVE") {
        Ok(()) => {
            c.execute_batch("ROLLBACK").unwrap();
            println!("PROBE=acquired");
        }
        Err(e) => {
            assert!(spud_store::StoreError::from(e).is_busy());
            println!("PROBE=blocked");
        }
    }
}

pub fn blocked(path: &Path) -> bool {
    let module = module_path!().split_once("::").unwrap().1;
    let probe = format!("{module}::independent_writer_probe");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([probe.as_str(), "--exact", "--nocapture"])
        .env_clear()
        .env("SPUD_CONSUMER_WRITER_PROBE", path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("PROBE=blocked") || text.contains("PROBE=acquired"));
    text.contains("PROBE=blocked")
}

pub fn initialize(path: &Path) {
    let db = open_rw(&DbPath::new(path).unwrap(), &OpenOptions::python_shared()).unwrap();
    db.execute_batch("CREATE TABLE fixture(x)").unwrap();
    drop(db);
}

// The worker must signal ONLY while the real raw descriptor is open, then wait
// for close. A timeout bounds failures; channel events establish the schedule.
pub fn boundary(path: &Path, work: impl FnOnce(Sender<()>, Receiver<()>) + Send + 'static) {
    let p = DbPath::new(path).unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (close_tx, close_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || work(ready_tx, close_rx));
    ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let result = open_rw(&p, &OpenOptions::python_shared());
    let early = match result {
        Ok(db) => {
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
            Some(db)
        }
        Err(e) => {
            assert_eq!(e.code(), "raw_file_in_use");
            None
        }
    };
    if early.is_none() {
        assert_eq!(spud_store::open_ro(&p, &OpenOptions::read_only()).unwrap_err().code(), "raw_file_in_use");
        let hot_path = path.with_extension("hot.sqlite");
        let mut hot = open_rw(&DbPath::new(hot_path).unwrap(), &OpenOptions::python_shared()).unwrap();
        assert_eq!(hot.attach(&p, "held", &OpenOptions::read_only()).unwrap_err().code(), "raw_file_in_use");
    } else {
        assert!(blocked(path), "precondition: writer lock held before raw close");
    }
    close_tx.send(()).unwrap();
    worker.join().unwrap();
    let db = early.unwrap_or_else(|| {
        // Staged outputs normalize to public modes; restore private fixture
        // permissions only after the real consumer has closed, for SQLite admission.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let db = open_rw(&p, &OpenOptions::python_shared()).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        db
    });
    assert!(blocked(path), "raw descriptor close released SQLite locks; independent writer admitted");
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    assert!(!blocked(path));
}
