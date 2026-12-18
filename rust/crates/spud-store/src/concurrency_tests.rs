//! Controlled schedules: the raw descriptor is held open until a competing
//! opener either acquires SQLite locks (old bug) or hits the lifecycle gate.
use crate::{Db, DbPath, OpenOptions, open_ro, open_rw};
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::Path;
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

type Hook = Box<dyn Fn(&str)>;
thread_local! {
    pub(crate) static ATOMIC_TEMP_SUFFIX: Cell<Option<u64>> = const { Cell::new(None) };
    pub(crate) static FAIL_RAW: Cell<bool> = const { Cell::new(false) };
    static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
}

pub(crate) fn hook(point: &str) {
    HOOK.with(|h| {
        if let Some(f) = h.borrow().as_ref() {
            f(point);
        }
    });
}

pub(crate) fn raw_fault() -> Result<(), crate::StoreError> {
    if FAIL_RAW.with(|f| f.replace(false)) {
        Err(std::io::Error::other("injected raw I/O error").into())
    } else {
        Ok(())
    }
}

fn install(f: impl Fn(&str) + 'static) {
    HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)));
}

fn temp() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

#[test]
fn private_atomic_write_preserves_occupied_temporary() {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    let dir = temp();
    let path = dir.path().join("fixture");
    let occupied = dir.path().join(format!(".fixture.tmp-{}-42", std::process::id()));
    fs::write(&occupied, b"retained").unwrap();
    let inode = fs::symlink_metadata(&occupied).unwrap().ino();

    ATOMIC_TEMP_SUFFIX.with(|next| next.set(Some(42)));
    let err = crate::fs::write_private_file_atomic(&path, b"replacement").unwrap_err();
    assert!(matches!(err, crate::StoreError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists));
    let entry = fs::symlink_metadata(&occupied).unwrap();
    assert!(entry.is_file());
    assert_eq!(entry.ino(), inode);
    assert_eq!(fs::read(&occupied).unwrap(), b"retained");
    assert!(!path.exists());
}

const BARE_PROBE: &str = "SPUD_STORE_BARE_NAME_PROBE";
/// Child half of `private_create_of_bare_name_succeeds_or_creates_nothing`; runs only when spawned.
#[test]
fn bare_name_create_probe() {
    if std::env::var_os(BARE_PROBE).is_none() {
        return;
    }
    match crate::fs::create_private_file_excl(Path::new("bare-name")) {
        Ok(_) => println!("BARE=created"),
        Err(e) => println!("BARE=error:{}", e.code()),
    }
}

#[test]
fn private_create_of_bare_name_succeeds_or_creates_nothing() {
    // A one-component relative name has an empty parent. Creation must not
    // leave a file behind while reporting failure (the directory sync used to
    // open "" after the file existed). Runs in a child: the working directory
    // is process-wide.
    let dir = temp();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["concurrency_tests::bare_name_create_probe", "--exact", "--nocapture", "--test-threads=1"])
        .env_clear()
        .env(BARE_PROBE, "1")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "probe: {out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let exists = dir.path().join("bare-name").exists();
    assert!(stdout.contains("BARE=created"), "{stdout}");
    assert!(exists);
}

const PROBE: &str = "SPUD_STORE_CONCURRENT_PROBE";
#[test]
fn independent_writer_probe() {
    let Ok(path) = std::env::var(PROBE) else { return };
    let c =
        crate::rusqlite::Connection::open_with_flags(path, crate::rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
    c.busy_timeout(Duration::ZERO).unwrap();
    match c.execute_batch("BEGIN EXCLUSIVE") {
        Ok(()) => {
            c.execute_batch("ROLLBACK").unwrap();
            println!("PROBE=acquired");
        }
        Err(e) => {
            assert!(crate::StoreError::from(e).is_busy());
            println!("PROBE=blocked");
        }
    }
}

fn blocked(path: &Path) -> bool {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["concurrency_tests::independent_writer_probe", "--exact", "--nocapture"])
        .env_clear()
        .env(PROBE, path)
        .output()
        .unwrap();
    assert!(out.status.success(), "probe: {out:?}");
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("PROBE=blocked") || s.contains("PROBE=acquired"), "{s}");
    s.contains("PROBE=blocked")
}

#[derive(Clone, Copy, Debug)]
enum Opener {
    Rw,
    Ro,
    Attach,
}
#[derive(Clone, Copy, Debug)]
enum Raw {
    Create,
    RwCreate,
    AttachCreate,
    Read,
    Config,
    Append,
    Atomic,
    Reader,
    ReaderAt,
    LeasedCreate,
}
enum Event {
    Contended,
    Locked(Db),
}

fn start_db(
    path: DbPath,
    opener: Opener,
    hot: Option<Db>,
    tx: Sender<Event>,
    handle_outlives_gate: bool,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let notify = tx.clone();
        install(move |point| {
            if point == "gate_contended" {
                notify.send(Event::Contended).unwrap();
            }
        });
        // A helper that returns a live handle keeps its raw lease after its gate
        // ends, until the caller closes it. Refusal in that window is the documented
        // fail-closed contract (fs.rs), so such schedules retry within a short bound;
        // a lease that never ends still fails the test.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let settled = |result: Result<(), crate::StoreError>| match result {
            Err(e) if handle_outlives_gate && e.code() == "raw_file_in_use" && std::time::Instant::now() < deadline => {
                std::thread::yield_now();
                false
            }
            other => {
                other.unwrap();
                true
            }
        };
        let db = match opener {
            Opener::Rw => loop {
                match open_rw(&path, &OpenOptions::python_shared()) {
                    Ok(db) => break db,
                    Err(e) => {
                        settled(Err(e));
                    }
                }
            },
            Opener::Ro => loop {
                match open_ro(&path, &OpenOptions::read_only()) {
                    Ok(db) => break db,
                    Err(e) => {
                        settled(Err(e));
                    }
                }
            },
            Opener::Attach => {
                let mut db = hot.unwrap();
                while !settled(db.attach(&path, "cold", &OpenOptions::python_shared())) {}
                db
            }
        };
        if matches!(opener, Opener::Ro) {
            db.execute_batch("BEGIN; SELECT count(*) FROM sqlite_schema;").unwrap();
        } else {
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
        }
        tx.send(Event::Locked(db)).unwrap();
    })
}

fn controlled(raw: Raw, opener: Opener, fail_raw: bool) {
    let d = temp();
    let path = DbPath::new(d.path().join("cold.sqlite")).unwrap();
    let hot = if matches!(opener, Opener::Attach) {
        Some(open_rw(&DbPath::new(d.path().join("hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap())
    } else {
        None
    };
    if !matches!(raw, Raw::Create | Raw::RwCreate | Raw::AttachCreate | Raw::LeasedCreate) {
        drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
    }
    let mut creator_hot = if matches!(raw, Raw::AttachCreate) {
        Some(
            open_rw(&DbPath::new(d.path().join("creator-hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap(),
        )
    } else {
        None
    };
    let (ready_tx, ready_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let p = path.clone();
    let worker = std::thread::spawn(move || {
        install(move |point| {
            if matches!(point, "raw_open" | "atomic_checked" | "reader_open" | "leased_create") {
                ready_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        });
        FAIL_RAW.with(|f| f.set(fail_raw));
        let result = match raw {
            Raw::Create => crate::fs::create_private_file_excl(p.as_path()).map(|_| ()),
            Raw::RwCreate => open_rw(&p, &OpenOptions::python_shared()).map(drop),
            Raw::AttachCreate => creator_hot.as_mut().unwrap().attach(&p, "cold", &OpenOptions::python_shared()),
            Raw::Read => {
                crate::fs::read_private_file_bounded(p.as_path(), 1 << 20, crate::fs::ModeRule::OwnerOnly).map(|_| ())
            }
            Raw::Config => crate::fs::read_trusted_config(p.as_path(), 1 << 20).map(|_| ()),
            Raw::Append => crate::fs::open_private_append(p.as_path()).map(drop),
            Raw::Atomic => crate::fs::write_private_file_atomic(p.as_path(), b""),
            Raw::Reader => crate::fs::open_regular_reader(p.as_path()).map(drop),
            Raw::ReaderAt => {
                use std::os::fd::AsFd;
                let dir = nix::fcntl::open(
                    p.as_path().parent().unwrap(),
                    nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_DIRECTORY,
                    nix::sys::stat::Mode::empty(),
                )
                .unwrap();
                crate::fs::open_regular_reader_at(dir.as_fd(), p.as_path().file_name().unwrap()).map(drop)
            }
            Raw::LeasedCreate => crate::fs::create_new_leased(p.as_path()).map(drop),
        };
        if fail_raw {
            assert_eq!(result.unwrap_err().code(), "io_error");
        } else {
            result.unwrap();
        }
    });
    ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let (tx, rx) = mpsc::channel();
    let handle_outlives_gate = matches!(raw, Raw::Append | Raw::Reader | Raw::ReaderAt | Raw::LeasedCreate);
    let opener_thread = start_db(path.clone(), opener, hot, tx, handle_outlives_gate);
    let event = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let early_db = match event {
        Event::Locked(db) => Some(db),
        Event::Contended => None,
    };
    if early_db.is_some() {
        assert!(blocked(path.as_path()), "precondition: SQLite lock acquired");
    }
    release_tx.send(()).unwrap();
    worker.join().unwrap();
    // The gate is shared, so a retry may briefly contend again; the receive timeout
    // still fails a schedule that never locks.
    let db = early_db.unwrap_or_else(|| {
        loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                Event::Locked(db) => break db,
                Event::Contended => {}
            }
        }
    });
    opener_thread.join().unwrap();
    if matches!(raw, Raw::Atomic) {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path.as_path()).unwrap();
        assert!(
            crate::registry::is_open((meta.dev(), meta.ino())),
            "replacement must finish before SQLite identity resolution"
        );
        if !matches!(opener, Opener::Attach) {
            assert_eq!((meta.dev(), meta.ino()), db.inode());
        }
    } else {
        assert!(blocked(path.as_path()), "{raw:?}/{opener:?}: raw close released SQLite's POSIX locks");
    }
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    if !matches!(raw, Raw::Atomic) {
        assert!(!blocked(path.as_path()), "writer available after rollback/drop");
    }
}

macro_rules! schedule_test {
    ($name:ident, $raw:ident, $opener:ident) => {
        #[test]
        fn $name() {
            controlled(Raw::$raw, Opener::$opener, false);
        }
    };
}
schedule_test!(concurrent_creation_rw, Create, Rw);
schedule_test!(concurrent_creation_ro, Create, Ro);
schedule_test!(concurrent_creation_attach, Create, Attach);
schedule_test!(concurrent_rw_creator_rw, RwCreate, Rw);
schedule_test!(concurrent_rw_creator_ro, RwCreate, Ro);
schedule_test!(concurrent_rw_creator_attach, RwCreate, Attach);
schedule_test!(concurrent_attach_creator_rw, AttachCreate, Rw);
schedule_test!(concurrent_attach_creator_ro, AttachCreate, Ro);
schedule_test!(concurrent_attach_creator_attach, AttachCreate, Attach);
schedule_test!(concurrent_read_rw, Read, Rw);
schedule_test!(concurrent_read_ro, Read, Ro);
schedule_test!(concurrent_read_attach, Read, Attach);
schedule_test!(concurrent_config_read, Config, Rw);
schedule_test!(concurrent_append_close, Append, Rw);
schedule_test!(concurrent_atomic_replace, Atomic, Rw);
schedule_test!(concurrent_atomic_ro, Atomic, Ro);
schedule_test!(concurrent_atomic_attach, Atomic, Attach);
schedule_test!(concurrent_append_ro, Append, Ro);
schedule_test!(concurrent_append_attach, Append, Attach);
schedule_test!(concurrent_config_ro, Config, Ro);
schedule_test!(concurrent_config_attach, Config, Attach);

#[test]
fn concurrent_raw_errors_close_before_sqlite() {
    for raw in [Raw::Create, Raw::RwCreate, Raw::AttachCreate, Raw::Read, Raw::Config, Raw::Append, Raw::Atomic] {
        for opener in [Opener::Rw, Opener::Ro, Opener::Attach] {
            controlled(raw, opener, true);
        }
    }
}

#[test]
fn returned_append_lifetime_blocks_sqlite() {
    let d = temp();
    let path = DbPath::new(d.path().join("cold.sqlite")).unwrap();
    drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
    let mut raw = crate::fs::open_private_append(path.as_path()).unwrap();
    raw.write_all(b"").unwrap();
    for opener in [Opener::Rw, Opener::Ro, Opener::Attach] {
        let result = match opener {
            Opener::Rw => open_rw(&path, &OpenOptions::python_shared()).map(|_| ()),
            Opener::Ro => open_ro(&path, &OpenOptions::read_only()).map(|_| ()),
            Opener::Attach => {
                let mut db =
                    open_rw(&DbPath::new(d.path().join("hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap();
                db.attach(&path, "cold", &OpenOptions::python_shared())
            }
        };
        assert_eq!(result.unwrap_err().code(), "raw_file_in_use", "{opener:?}");
    }
    drop(raw);
    drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
}

fn reverse_schedule(opener: Opener) {
    let d = temp();
    let path = DbPath::new(d.path().join("cold.sqlite")).unwrap();
    drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
    let hot = if matches!(opener, Opener::Attach) {
        Some(open_rw(&DbPath::new(d.path().join("hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap())
    } else {
        None
    };
    let (ready_tx, ready_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (locked_tx, locked_rx) = mpsc::channel();
    let p = path.clone();
    let db_thread = std::thread::spawn(move || {
        install(move |point| {
            if point == "db_open" {
                ready_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        });
        let db = match opener {
            Opener::Rw => open_rw(&p, &OpenOptions::python_shared()).unwrap(),
            Opener::Ro => open_ro(&p, &OpenOptions::read_only()).unwrap(),
            Opener::Attach => {
                let mut db = hot.unwrap();
                db.attach(&p, "cold", &OpenOptions::python_shared()).unwrap();
                db
            }
        };
        if matches!(opener, Opener::Ro) {
            db.execute_batch("BEGIN; SELECT count(*) FROM sqlite_schema;").unwrap();
        } else {
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
        }
        locked_tx.send(db).unwrap();
    });
    ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let (raw_ready_tx, raw_ready_rx) = mpsc::channel();
    let (raw_release_tx, raw_release_rx) = mpsc::channel();
    let p = path.clone();
    let raw_thread = std::thread::spawn(move || {
        install(move |point| {
            if point == "gate_contended" || point == "raw_open" {
                raw_ready_tx.send(()).unwrap();
                if point == "raw_open" {
                    raw_release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                }
            }
        });
        crate::fs::read_private_file_bounded(p.as_path(), 1 << 20, crate::fs::ModeRule::OwnerOnly)
    });
    raw_ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    release_tx.send(()).unwrap();
    let db = locked_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let _ = raw_release_tx.send(());
    let result = raw_thread.join().unwrap();
    db_thread.join().unwrap();
    assert!(blocked(path.as_path()), "{opener:?}: SQLite open-to-registration window lost locks");
    assert_eq!(result.unwrap_err().code(), "open_database_inode");
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
}
#[test]
fn sqlite_open_registration_window_excludes_raw_reads() {
    for opener in [Opener::Rw, Opener::Ro, Opener::Attach] {
        reverse_schedule(opener);
    }
}

#[test]
fn append_clones_and_thread_movement_keep_the_lease() {
    use std::io::Seek;
    let d = temp();
    let path = DbPath::new(d.path().join("state")).unwrap();
    let raw = crate::fs::open_private_append(path.as_path()).unwrap();
    raw.lock().unwrap();
    raw.unlock().unwrap();
    let mut clone = raw.try_clone().unwrap();
    clone.write_all(b"").unwrap();
    clone.rewind().unwrap();
    clone.sync_all().unwrap();
    drop(raw);
    assert_eq!(open_rw(&path, &OpenOptions::python_shared()).unwrap_err().code(), "raw_file_in_use");
    let (tx, rx) = mpsc::channel();
    let p = path.clone();
    let worker = std::thread::spawn(move || {
        assert_eq!(open_ro(&p, &OpenOptions::read_only()).unwrap_err().code(), "raw_file_in_use");
        drop(clone);
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    worker.join().unwrap();
    let db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(blocked(path.as_path()));
    db.close().unwrap();
    assert!(!blocked(path.as_path()));
}

#[test]
fn sqlite_errors_detach_and_close_retain_or_release_leases_correctly() {
    let d = temp();
    let path = DbPath::new(d.path().join("main.sqlite")).unwrap();
    let cold = DbPath::new(d.path().join("cold.sqlite")).unwrap();
    let opts = OpenOptions::python_shared();
    let bad = OpenOptions { max_bytes: Some(0), ..opts.clone() };
    assert_eq!(open_rw(&path, &bad).unwrap_err().code(), "store_budget");
    crate::fs::read_private_file_bounded(path.as_path(), 1 << 20, crate::fs::ModeRule::OwnerOnly).unwrap();
    let mut db = open_rw(&path, &opts).unwrap();
    db.attach(&cold, "cold", &opts).unwrap();
    db.execute_batch("CREATE TABLE cold.t(x); BEGIN; INSERT INTO cold.t VALUES(1);").unwrap();
    // SQLite reports DETACH of a transaction-locked schema as SQLITE_ERROR,
    // rather than SQLITE_BUSY. The attachment must remain registered.
    assert_eq!(db.detach("cold").unwrap_err().code(), "sqlite_error");
    assert_eq!(crate::fs::open_private_append(cold.as_path()).unwrap_err().code(), "open_database_inode");
    db.execute_batch("ROLLBACK").unwrap();
    db.detach("cold").unwrap();
    drop(crate::fs::open_private_append(cold.as_path()).unwrap());
    let other = open_ro(&path, &OpenOptions::read_only()).unwrap();
    db.close().unwrap();
    assert_eq!(crate::fs::open_private_append(path.as_path()).unwrap_err().code(), "open_database_inode");
    other.close().unwrap();
    drop(crate::fs::open_private_append(path.as_path()).unwrap());

    // Post-ATTACH configuration can fail, leaving a real attached connection.
    let mut db = open_rw(&path, &opts).unwrap();
    let cold_writer = open_rw(&cold, &opts).unwrap();
    cold_writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let wal = OpenOptions { busy_timeout: Duration::ZERO, ..OpenOptions::rust_owned() };
    // The existing main timeout is used by ATTACH; set zero explicitly.
    db.busy_timeout(Duration::ZERO).unwrap();
    assert!(db.attach(&cold, "cold", &wal).is_err());
    assert_eq!(crate::fs::open_private_append(cold.as_path()).unwrap_err().code(), "open_database_inode");
    cold_writer.execute_batch("ROLLBACK").unwrap();
    drop(cold_writer);
    assert_eq!(crate::fs::open_private_append(cold.as_path()).unwrap_err().code(), "open_database_inode");
    db.close().unwrap();
    drop(crate::fs::open_private_append(cold.as_path()).unwrap());
}

#[test]
fn failed_sqlite_close_fails_closed_on_main_and_attached_inodes() {
    for explicit in [false, true] {
        let d = temp();
        let path = DbPath::new(d.path().join("main.sqlite")).unwrap();
        let cold = DbPath::new(d.path().join("cold.sqlite")).unwrap();
        let mut db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
        db.attach(&cold, "cold", &OpenOptions::python_shared()).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let stmt = db.prepare("SELECT 1").unwrap();
        std::mem::forget(stmt); // Safe Rust can leave sqlite3_close returning BUSY.
        if explicit {
            assert!(db.close().unwrap_err().is_busy());
        } else {
            drop(db);
        }
        for p in [&path, &cold] {
            assert_eq!(
                crate::fs::read_private_file_bounded(p.as_path(), 1 << 20, crate::fs::ModeRule::OwnerOnly)
                    .unwrap_err()
                    .code(),
                "open_database_inode"
            );
            assert!(blocked(p.as_path()), "failed close must retain SQLite locks and leases");
        }
    }
}

#[test]
fn raw_panic_closes_before_poisoned_gate_is_recovered() {
    let d = temp();
    let path = DbPath::new(d.path().join("state")).unwrap();
    let p = path.clone();
    assert!(
        std::thread::spawn(move || {
            install(|point| {
                if point == "raw_open" {
                    panic!("injected unwind with raw descriptor");
                }
            });
            let _ = crate::fs::create_private_file_excl(p.as_path());
        })
        .join()
        .is_err()
    );
    let db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(blocked(path.as_path()));
    drop(db);
    drop(crate::fs::open_private_append(path.as_path()).unwrap());
}

#[test]
fn companions_are_reserved_before_they_exist_and_for_returned_raw_handles() {
    use crate::fs::{self, ModeRule};
    let d = temp();
    let path = DbPath::new(d.path().join("wal.sqlite")).unwrap();
    let db = open_rw(&path, &OpenOptions::rust_owned()).unwrap();
    db.execute_batch("CREATE TABLE t(x); BEGIN IMMEDIATE").unwrap();
    for suffix in crate::db::COMPANION_SUFFIXES {
        let p = path.companion(suffix);
        assert_eq!(fs::create_private_file_excl(&p).unwrap_err().code(), "open_database_inode");
        assert_eq!(fs::write_private_file_atomic(&p, b"").unwrap_err().code(), "open_database_inode");
        assert_eq!(fs::open_private_append(&p).unwrap_err().code(), "open_database_inode");
        if p.exists() {
            assert_eq!(
                fs::read_private_file_bounded(&p, 1 << 20, ModeRule::OwnerOnly).unwrap_err().code(),
                "open_database_inode"
            );
            assert_eq!(fs::read_trusted_config(&p, 1 << 20).unwrap_err().code(), "open_database_inode");
        }
    }
    assert!(blocked(path.as_path()));
    db.execute_batch("ROLLBACK").unwrap();
    db.close().unwrap();
    // Future companion name conflicts also block opening the main database.
    let raw = fs::open_private_append(&path.companion("-journal")).unwrap();
    assert_eq!(open_rw(&path, &OpenOptions::rust_owned()).unwrap_err().code(), "raw_file_in_use");
    assert_eq!(open_ro(&path, &OpenOptions::read_only()).unwrap_err().code(), "raw_file_in_use");
    let mut hot = open_rw(&DbPath::new(d.path().join("hot")).unwrap(), &OpenOptions::python_shared()).unwrap();
    assert_eq!(hot.attach(&path, "cold", &OpenOptions::rust_owned()).unwrap_err().code(), "raw_file_in_use");
    drop(raw);
    drop(open_rw(&path, &OpenOptions::rust_owned()).unwrap());
}

#[test]
fn supported_shm_reader_preserves_wal_lock() {
    let d = temp();
    let path = DbPath::new(d.path().join("wal.sqlite")).unwrap();
    let db = open_rw(&path, &OpenOptions::rust_owned()).unwrap();
    db.execute_batch("CREATE TABLE t(x); BEGIN IMMEDIATE").unwrap();
    assert!(blocked(path.as_path()), "precondition: WAL writer excludes independent writer");
    let result = crate::fs::read_private_file_bounded(&path.companion("-shm"), 1 << 20, crate::fs::ModeRule::OwnerOnly);
    // Check the actual external lock before checking the refusal code: the old
    // supported helper succeeded and its descriptor close lost the WAL lock.
    assert!(blocked(path.as_path()), "supported raw SHM read released the WAL writer's POSIX locks");
    assert_eq!(result.unwrap_err().code(), "open_database_inode");
    db.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn helper_permissions_and_links_remain_refused() {
    use crate::fs::{self, ModeRule};
    use std::os::unix::fs::{PermissionsExt, symlink};
    let d = temp();
    let path = d.path().join("state");
    fs::create_private_file_excl(&path).unwrap();
    let check = |code| {
        assert_eq!(fs::read_private_file_bounded(&path, 64, ModeRule::OwnerOnly).unwrap_err().code(), code);
        assert_eq!(fs::open_private_append(&path).unwrap_err().code(), code);
        assert_eq!(fs::write_private_file_atomic(&path, b"x").unwrap_err().code(), code);
        assert_eq!(fs::read_trusted_config(&path, 64).unwrap_err().code(), code);
    };
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o646)).unwrap();
    check("file_permissions");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let other = d.path().join("other");
    std::fs::hard_link(&path, &other).unwrap();
    check("file_hard_linked");
    std::fs::remove_file(&path).unwrap();
    symlink(&other, &path).unwrap();
    check("symbolic_path_refused");
}

#[test]
fn streaming_reader_and_output_finite_boundaries_exclude_sqlite_through_close() {
    // `controlled` was written for helpers whose close is inside Operation.
    // Returned handles can correctly reject an opener in the return-to-drop
    // window. Explicit channels below cover both permitted outcomes.
    for raw in [Raw::Reader, Raw::ReaderAt, Raw::LeasedCreate] {
        for opener in [Opener::Rw, Opener::Ro, Opener::Attach] {
            for fail in [false, true] {
                streaming_boundary(raw, opener, fail);
            }
        }
    }
}

fn streaming_boundary(raw: Raw, opener: Opener, fail: bool) {
    use std::os::fd::AsFd;
    let d = temp();
    let p = DbPath::new(d.path().join("input.sqlite")).unwrap();
    if !matches!(raw, Raw::LeasedCreate) {
        drop(open_rw(&p, &OpenOptions::python_shared()).unwrap());
    }
    let mut hot = open_rw(&DbPath::new(d.path().join("hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (close_tx, close_rx) = mpsc::channel();
    let path = p.clone();
    let worker = std::thread::spawn(move || {
        install(move |point| {
            if matches!(point, "reader_open" | "leased_create") {
                ready_tx.send(()).unwrap();
                close_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        });
        FAIL_RAW.with(|f| f.set(fail));
        let result = match raw {
            Raw::Reader => crate::fs::open_regular_reader(path.as_path()),
            Raw::ReaderAt => {
                let dir = nix::fcntl::open(
                    path.as_path().parent().unwrap(),
                    nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_DIRECTORY,
                    nix::sys::stat::Mode::empty(),
                )
                .unwrap();
                crate::fs::open_regular_reader_at(dir.as_fd(), path.as_path().file_name().unwrap())
            }
            Raw::LeasedCreate => crate::fs::create_new_leased(path.as_path()),
            _ => unreachable!(),
        };
        if fail {
            assert_eq!(result.unwrap_err().code(), "io_error");
        } else {
            drop(result.unwrap());
        }
    });
    ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let (gate_tx, gate_rx) = mpsc::channel();
    let path = p.clone();
    let db_thread = std::thread::spawn(move || {
        install(move |point| {
            if point == "gate_contended" {
                gate_tx.send(()).unwrap();
            }
        });
        match opener {
            Opener::Rw => open_rw(&path, &OpenOptions::python_shared()),
            Opener::Ro => open_ro(&path, &OpenOptions::read_only()),
            Opener::Attach => hot.attach(&path, "cold", &OpenOptions::python_shared()).map(|()| hot),
        }
    });
    gate_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    close_tx.send(()).unwrap();
    worker.join().unwrap();
    let db = match db_thread.join().unwrap() {
        Ok(db) => db,
        Err(e) => {
            assert_eq!(e.code(), "raw_file_in_use");
            // Reservation refusal is allowed until the returned fd actually closes.
            open_rw(&p, &OpenOptions::python_shared()).unwrap()
        }
    };
    if matches!(opener, Opener::Ro) {
        db.execute_batch("BEGIN; SELECT count(*) FROM sqlite_schema").unwrap();
    } else {
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
    }
    assert!(blocked(p.as_path()), "{raw:?}/{opener:?}/{fail}: close lost locks");
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    assert!(!blocked(p.as_path()));
}

fn denied_all(path: &DbPath, hot: &mut Db) {
    assert_eq!(open_rw(path, &OpenOptions::python_shared()).unwrap_err().code(), "raw_file_in_use");
    assert_eq!(open_ro(path, &OpenOptions::read_only()).unwrap_err().code(), "raw_file_in_use");
    assert_eq!(hot.attach(path, "held", &OpenOptions::read_only()).unwrap_err().code(), "raw_file_in_use");
}

#[test]
fn streaming_handle_clones_move_threads_and_reserve_replaced_names_and_inodes() {
    use std::io::{Read, Seek};
    for create in [false, true] {
        let d = temp();
        let path = DbPath::new(d.path().join("state.sqlite")).unwrap();
        let mut hot =
            open_rw(&DbPath::new(d.path().join("hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap();
        let raw = if create {
            crate::fs::create_new_leased(path.as_path()).unwrap()
        } else {
            drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
            crate::fs::open_regular_reader(path.as_path()).unwrap()
        };
        denied_all(&path, &mut hot);
        let mut clone = raw.try_clone().unwrap();
        clone.rewind().unwrap();
        let n = clone.read(&mut [0u8; 16]).unwrap();
        assert_eq!(clone.stream_position().unwrap(), n as u64);
        drop(raw);
        let moved = DbPath::new(d.path().join("moved.sqlite")).unwrap();
        std::fs::rename(path.as_path(), moved.as_path()).unwrap();
        // Both the original missing name and renamed inode stay reserved.
        denied_all(&path, &mut hot);
        denied_all(&moved, &mut hot);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (close_tx, close_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            close_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            drop(clone);
        });
        ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        denied_all(&moved, &mut hot);
        close_tx.send(()).unwrap();
        thread.join().unwrap();
        let db = open_rw(&moved, &OpenOptions::python_shared()).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(blocked(moved.as_path()));
        db.execute_batch("ROLLBACK").unwrap();
        drop(db);
        assert!(!blocked(moved.as_path()));
    }
}

#[test]
fn replaced_reader_name_does_not_close_a_live_database_descriptor() {
    let d = temp();
    let path = DbPath::new(d.path().join("db.sqlite")).unwrap();
    let db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let input = d.path().join("input");
    crate::fs::write_private_file_atomic(&input, b"read me").unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel();
    let p = input.clone();
    let thread = std::thread::spawn(move || {
        install(move |point| {
            if point == "reader_checked" {
                ready_tx.send(()).unwrap();
                go_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        });
        crate::fs::open_regular_reader(&p)
    });
    ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    std::fs::remove_file(&input).unwrap();
    std::fs::hard_link(path.as_path(), &input).unwrap();
    assert!(blocked(path.as_path()));
    go_tx.send(()).unwrap();
    assert_eq!(thread.join().unwrap().unwrap_err().code(), "open_database_inode");
    assert!(blocked(path.as_path()), "error cleanup dropped the swapped database fd");
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    assert!(!blocked(path.as_path()));
}

#[test]
fn streaming_companions_created_after_registration_and_aliases_are_excluded() {
    let d = temp();
    let path = DbPath::new(d.path().join("db.sqlite")).unwrap();
    let db = open_rw(&path, &OpenOptions::rust_owned()).unwrap();
    db.execute_batch("CREATE TABLE t(x); BEGIN IMMEDIATE; INSERT INTO t VALUES(1)").unwrap();
    assert!(blocked(path.as_path()));
    for suffix in ["-wal", "-shm", "-journal"] {
        let companion = path.companion(suffix);
        assert_eq!(crate::fs::create_new_leased(&companion).unwrap_err().code(), "open_database_inode");
        if companion.exists() {
            assert_eq!(crate::fs::open_regular_reader(&companion).unwrap_err().code(), "open_database_inode");
            let alias = d.path().join(format!("alias{suffix}"));
            std::fs::hard_link(&companion, &alias).unwrap();
            assert_eq!(crate::fs::open_regular_reader(&alias).unwrap_err().code(), "open_database_inode");
            std::fs::remove_file(alias).unwrap();
        }
        assert!(blocked(path.as_path()));
    }
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    assert!(!blocked(path.as_path()));
}

#[test]
fn streaming_panic_closes_before_gate_recovery_and_reader_validates_components() {
    for create in [false, true] {
        let d = temp();
        let path = DbPath::new(d.path().join("db.sqlite")).unwrap();
        if !create {
            drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
        }
        let p = path.clone();
        assert!(
            std::thread::spawn(move || {
                install(|point| {
                    if matches!(point, "reader_open" | "leased_create") {
                        panic!("injected");
                    }
                });
                if create {
                    crate::fs::create_new_leased(p.as_path())
                } else {
                    crate::fs::open_regular_reader(p.as_path())
                }
            })
            .join()
            .is_err()
        );
        let db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(blocked(path.as_path()));
        db.execute_batch("ROLLBACK").unwrap();
    }
    use std::os::fd::AsFd;
    let d = temp();
    let fd = nix::fcntl::open(
        d.path(),
        nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_DIRECTORY,
        nix::sys::stat::Mode::empty(),
    )
    .unwrap();
    for name in [".", "..", "a/b", "/a"] {
        assert_eq!(
            crate::fs::open_regular_reader_at(fd.as_fd(), std::ffi::OsStr::new(name)).unwrap_err().code(),
            "invalid_db_path"
        );
    }
    let real = d.path().join("real");
    crate::fs::write_private_file_atomic(&real, b"x").unwrap();
    std::os::unix::fs::symlink(&real, d.path().join("link")).unwrap();
    assert_eq!(crate::fs::open_regular_reader(&d.path().join("link")).unwrap_err().code(), "not_regular_file");
}

#[test]
fn finite_private_read_config_and_append_replacement_cleanup_preserves_existing_locks() {
    for raw in [Raw::Read, Raw::Config, Raw::Append] {
        let d = temp();
        let path = DbPath::new(d.path().join("db.sqlite")).unwrap();
        let db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
        db.execute_batch("CREATE TABLE fixture(x); BEGIN IMMEDIATE").unwrap();
        let input = d.path().join("input");
        crate::fs::write_private_file_atomic(&input, b"read me").unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel();
        let p = input.clone();
        let worker = std::thread::spawn(move || {
            install(move |point| {
                if point == "raw_checked" {
                    ready_tx.send(()).unwrap();
                    go_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                }
            });
            match raw {
                Raw::Read => {
                    crate::fs::read_private_file_bounded(&p, 1 << 20, crate::fs::ModeRule::OwnerOnly).map(drop)
                }
                Raw::Config => crate::fs::read_trusted_config(&p, 1 << 20).map(drop),
                Raw::Append => crate::fs::open_private_append(&p).map(drop),
                _ => unreachable!(),
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        std::fs::remove_file(&input).unwrap();
        std::fs::hard_link(path.as_path(), &input).unwrap();
        assert!(blocked(path.as_path()));
        go_tx.send(()).unwrap();
        assert_eq!(worker.join().unwrap().unwrap_err().code(), "open_database_inode");
        assert!(blocked(path.as_path()), "{raw:?}: rejected replacement cleanup closed live database inode");
        db.execute_batch("ROLLBACK").unwrap();
        drop(db);
        assert!(!blocked(path.as_path()));
    }
}

#[test]
fn unlinked_output_reserves_old_name_and_remaining_inode_and_rejects_symlinks() {
    let d = temp();
    let path = DbPath::new(d.path().join("output.sqlite")).unwrap();
    let alias = DbPath::new(d.path().join("alias.sqlite")).unwrap();
    let file = crate::fs::create_new_leased(path.as_path()).unwrap();
    std::fs::hard_link(path.as_path(), alias.as_path()).unwrap();
    std::fs::remove_file(path.as_path()).unwrap();
    assert_eq!(open_rw(&path, &OpenOptions::python_shared()).unwrap_err().code(), "raw_file_in_use");
    assert_eq!(open_rw(&alias, &OpenOptions::python_shared()).unwrap_err().code(), "raw_file_in_use");
    drop(file);
    let db = open_rw(&alias, &OpenOptions::python_shared()).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(blocked(alias.as_path()));
    db.execute_batch("ROLLBACK").unwrap();
    drop(db);
    assert!(!blocked(alias.as_path()));
    let link = d.path().join("link");
    std::os::unix::fs::symlink(alias.as_path(), &link).unwrap();
    assert!(crate::fs::create_new_leased(&link).is_err());
    assert_eq!(crate::fs::open_regular_reader(&link).unwrap_err().code(), "not_regular_file");
}

#[test]
fn streaming_reader_handles_sparse_multi_gb_files_and_companion_leases_without_allocating_contents() {
    use std::os::unix::fs::FileExt;
    let d = temp();
    let path = DbPath::new(d.path().join("large.sqlite")).unwrap();
    let file = crate::fs::create_new_leased(path.as_path()).unwrap();
    let size = 5 * 1024 * 1024 * 1024;
    file.set_len(size).unwrap();
    file.write_at(b"tail", size - 4).unwrap();
    drop(file);
    let reader = crate::fs::open_regular_reader(path.as_path()).unwrap();
    assert_eq!(reader.metadata().unwrap().len(), size);
    let mut tail = [0u8; 4];
    reader.read_at(&mut tail, size - 4).unwrap();
    assert_eq!(&tail, b"tail");
    assert_eq!(open_ro(&path, &OpenOptions::read_only()).unwrap_err().code(), "raw_file_in_use");
    drop(reader);
    // A reader/clone on any companion blocks main open and ATTACH.
    let main = DbPath::new(d.path().join("main.sqlite")).unwrap();
    drop(open_rw(&main, &OpenOptions::python_shared()).unwrap());
    let mut hot = open_rw(&DbPath::new(d.path().join("hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap();
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = main.companion(suffix);
        drop(crate::fs::create_new_leased(&p).unwrap());
        let reader = crate::fs::open_regular_reader(&p).unwrap();
        let clone = reader.try_clone().unwrap();
        drop(reader);
        denied_all(&main, &mut hot);
        drop(clone);
        std::fs::remove_file(p).unwrap();
        let db = open_rw(&main, &OpenOptions::python_shared()).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(blocked(main.as_path()));
        db.execute_batch("ROLLBACK").unwrap();
        drop(db);
        assert!(!blocked(main.as_path()));
    }
}

#[test]
fn companion_with_a_real_extra_link_still_refuses() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp();
    let path = crate::DbPath::new(dir.path().join("linked.db")).unwrap();
    let wal = path.companion("-wal");
    std::fs::write(&wal, b"").unwrap();
    std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&wal, dir.path().join("alias")).unwrap();
    let opened = crate::open_rw(&path, &crate::OpenOptions::rust_owned());
    assert!(matches!(opened, Err(crate::StoreError::Companion)));
}

#[test]
fn store_is_not_recreated_over_a_log_that_still_holds_evidence() {
    // SQLite deletes a `-wal` or `-journal` it finds beside an empty main file, without an
    // error. Recreating a lost store must therefore refuse, or committed rows still held
    // only in the log are destroyed by the open itself.
    let d = temp();
    let live = DbPath::new(d.path().join("live.sqlite")).unwrap();
    let db = open_rw(&live, &OpenOptions::rust_owned()).unwrap();
    db.execute_batch("CREATE TABLE evidence(x); INSERT INTO evidence VALUES('kept')").unwrap();
    let wal = std::fs::read(live.companion("-wal")).unwrap();
    assert!(!wal.is_empty(), "precondition: the rows are still in the log");
    let place = |p: &Path, bytes: &[u8]| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(p, bytes).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    for (file, suffix, main_left_empty) in
        [("a.sqlite", "-wal", false), ("b.sqlite", "-journal", false), ("c.sqlite", "-wal", true)]
    {
        let lost = DbPath::new(d.path().join(file)).unwrap();
        place(&lost.companion(suffix), &wal);
        if main_left_empty {
            place(lost.as_path(), b"");
        }
        for opts in [OpenOptions::rust_owned(), OpenOptions::python_shared()] {
            let opened = open_rw(&lost, &opts).map(drop);
            assert!(std::fs::read(lost.companion(suffix)).is_ok_and(|b| b == wal), "{file}: log destroyed");
            assert_eq!(opened.unwrap_err().code(), "companion_file_permissions", "{file}");
        }
        assert_eq!(lost.as_path().exists(), main_left_empty, "{file}: no new main file");
        let mut hot =
            open_rw(&DbPath::new(d.path().join("hot.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap();
        assert_eq!(
            hot.attach(&lost, "cold", &OpenOptions::python_shared()).unwrap_err().code(),
            "companion_file_permissions"
        );
        if main_left_empty {
            assert_eq!(
                open_ro(&lost, &OpenOptions::read_only()).map(drop).unwrap_err().code(),
                "companion_file_permissions"
            );
        }
        assert!(std::fs::read(lost.companion(suffix)).unwrap() == wal, "{file}: log changed");
    }
    // An empty log holds nothing, and an interrupted first creation (empty main file beside its
    // rollback journal) is not a lost store: both still open.
    let fresh = DbPath::new(d.path().join("fresh.sqlite")).unwrap();
    place(&fresh.companion("-wal"), b"");
    drop(open_rw(&fresh, &OpenOptions::rust_owned()).unwrap());
    let first = DbPath::new(d.path().join("first.sqlite")).unwrap();
    place(first.as_path(), b"");
    place(&first.companion("-journal"), &wal);
    drop(open_rw(&first, &OpenOptions::python_shared()).unwrap());
    // A store takes its first page before it can have log frames.
    let main = DbPath::new(d.path().join("new.sqlite")).unwrap();
    let new = open_rw(&main, &OpenOptions::rust_owned()).unwrap();
    assert!(std::fs::metadata(main.as_path()).unwrap().len() > 0);
    drop(new);
}

#[test]
fn inode_of_a_finished_rollback_journal_does_not_stay_refused() {
    // The journal seen at open is deleted when its transaction ends (or when a crash's hot
    // journal is rolled back by that open) and its inode number goes to the next new file. That
    // file is not a database: refusing it for the life of the connection loses state writes.
    use crate::fs::{self, ModeRule};
    let d = temp();
    let path = DbPath::new(d.path().join("queue.sqlite")).unwrap();
    let writer = open_rw(&path, &OpenOptions::python_shared()).unwrap();
    writer.execute_batch("CREATE TABLE t(x); BEGIN IMMEDIATE; INSERT INTO t VALUES(1)").unwrap();
    let journal = path.companion("-journal");
    assert!(journal.exists(), "precondition: transaction in progress");
    let second = open_rw(&path, &OpenOptions::python_shared()).unwrap();
    // Keep the inode, as a file system that hands the number out again would.
    let state = d.path().join("state.json");
    std::fs::hard_link(&journal, &state).unwrap();
    // While it is the live journal it is refused, under any name.
    assert_eq!(fs::open_regular_reader(&state).unwrap_err().code(), "open_database_inode");
    assert_eq!(fs::open_regular_reader(&journal).unwrap_err().code(), "open_database_inode");
    writer.execute_batch("ROLLBACK").unwrap();
    assert!(!journal.exists());
    fs::read_private_file_bounded(&state, 1 << 20, ModeRule::ExactlyOwnerRw).unwrap();
    fs::write_private_file_atomic(&state, b"{}").unwrap();
    // The database, its names and its locks stay protected.
    second.execute_batch("BEGIN IMMEDIATE").unwrap();
    for p in [path.as_path(), &journal] {
        assert_eq!(fs::write_private_file_atomic(p, b"x").unwrap_err().code(), "open_database_inode");
    }
    assert!(blocked(path.as_path()));
    second.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn read_write_open_refuses_a_file_sqlite_could_only_open_read_only() {
    // SQLite quietly retries a refused read-write open as read-only (a file system remounted
    // read-only, a mode change), and then even BEGIN IMMEDIATE succeeds without a lock.
    use std::os::unix::fs::PermissionsExt;
    let d = temp();
    let path = DbPath::new(d.path().join("store.sqlite")).unwrap();
    drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
    let p = path.clone();
    let opened = std::thread::spawn(move || {
        let target = p.clone();
        install(move |point| {
            if point == "db_checked" {
                std::fs::set_permissions(target.as_path(), std::fs::Permissions::from_mode(0o400)).unwrap();
            }
        });
        open_rw(&p, &OpenOptions::python_shared()).map(drop).map_err(|e| e.code())
    })
    .join()
    .unwrap();
    assert_eq!(opened, Err("read_only_connection"));
    std::fs::set_permissions(path.as_path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
}

#[test]
fn read_write_attach_refuses_a_file_sqlite_could_only_attach_read_only() {
    // ATTACH makes the same quiet read-only retry. Neither `Preserve` (which asks nothing) nor
    // `Delete` (already the file's mode) reports it.
    use std::os::unix::fs::PermissionsExt;
    let chmod =
        |p: &DbPath, bits| std::fs::set_permissions(p.as_path(), std::fs::Permissions::from_mode(bits)).unwrap();
    let delete = OpenOptions::python_shared();
    let preserve = OpenOptions { journal_mode: crate::JournalMode::Preserve, ..delete.clone() };
    for (opts, in_transaction) in [(&preserve, false), (&delete, false), (&preserve, true), (&delete, true)] {
        let case = format!("{:?}, in a transaction: {in_transaction}", opts.journal_mode);
        let d = temp();
        let hot = DbPath::new(d.path().join("hot.sqlite")).unwrap();
        let cold = DbPath::new(d.path().join("cold.sqlite")).unwrap();
        open_rw(&cold, &delete).unwrap().execute_batch("CREATE TABLE t(x)").unwrap();
        let mut db = open_rw(&hot, &delete).unwrap();
        if in_transaction {
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
        }
        // The file turns read-only after its metadata was checked, before SQLite opens it.
        let (target, attach_opts) = (cold.clone(), opts.clone());
        let (mut db, attached) = std::thread::spawn(move || {
            let file = target.clone();
            install(move |point| {
                if point == "db_checked" {
                    std::fs::set_permissions(file.as_path(), std::fs::Permissions::from_mode(0o400)).unwrap();
                }
            });
            let attached = db.attach(&target, "cold", &attach_opts).map_err(|e| e.code());
            (db, attached)
        })
        .join()
        .unwrap();
        assert_eq!(attached, Err("read_only_connection"), "{case}");
        // Nothing stays behind: not the schema, not the alias, not the inode's reservation.
        let sql = "SELECT count(*) FROM pragma_database_list WHERE name='cold'";
        assert_eq!(db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(), 0, "{case}");
        assert_eq!(db.detach("cold").unwrap_err().code(), "invalid_alias", "{case}");
        crate::fs::read_private_file_bounded(cold.as_path(), 1 << 20, crate::fs::ModeRule::OwnerOnly).unwrap();
        if in_transaction {
            assert!(blocked(hot.as_path()), "{case}: the main database's writer lock was lost");
            db.execute_batch("ROLLBACK").unwrap();
        }
        // The same handle attaches the file once it can be written again.
        chmod(&cold, 0o600);
        db.attach(&cold, "cold", opts).unwrap();
        db.execute_batch("INSERT INTO cold.t VALUES(1)").unwrap();
    }
}

#[test]
fn companions_coming_and_going_are_never_taken_for_hard_links() {
    // A busy writer unlinks and recreates `-journal` all the time; an lstat that lands in the
    // unlink sees zero links. That is an absent file, not a hard-linked one.
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let d = temp();
    let path = DbPath::new(d.path().join("queue.sqlite")).unwrap();
    let db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
    let journal = path.companion("-journal");
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let writer = std::thread::spawn(move || {
        use std::os::unix::fs::OpenOptionsExt;
        while !stopped.load(Ordering::Relaxed) {
            drop(std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&journal).unwrap());
            std::fs::remove_file(&journal).unwrap();
        }
    });
    // The same for a state file another process replaces with a rename.
    let state = d.path().join("state.json");
    crate::fs::create_private_file_excl(&state).unwrap();
    let (stopped, target) = (stop.clone(), state.clone());
    let replacer = std::thread::spawn(move || {
        use std::os::unix::fs::OpenOptionsExt;
        let next = target.with_extension("next");
        while !stopped.load(Ordering::Relaxed) {
            drop(std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&next).unwrap());
            std::fs::rename(&next, &target).unwrap();
        }
    });
    let (mut usage, mut open, mut file) = (0, 0, 0);
    for _ in 0..30_000 {
        usage += u32::from(db.usage().is_err());
        open += u32::from(crate::db::check_companions(&path).is_err());
        file += u32::from(crate::fs::check_private_file(&state, crate::fs::ModeRule::ExactlyOwnerRw).is_err());
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    replacer.join().unwrap();
    assert_eq!((usage, open, file), (0, 0, 0), "spurious refusals (usage, open, file)");
}

#[test]
fn db_close_in_flight_does_not_spuriously_reject_reused_inode() {
    // Between sqlite3_close() releasing an unlinked database (or WAL -shm) inode and
    // InodeGuard::drop() clearing STATE.db, another thread reusing that inode must wait
    // briefly for the finishing close instead of failing with a spurious OpenDbInode.
    let d = temp();
    let path = DbPath::new(d.path().join("closing.sqlite")).unwrap();
    let alias = d.path().join("alias.bin");
    let db = open_rw(&path, &OpenOptions::python_shared()).unwrap();
    // Hard-link models an immediate inode reuse onto another path once `closing.sqlite` is unlinked.
    std::fs::hard_link(path.as_path(), &alias).unwrap();
    // While the database is genuinely open (no close in flight), raw access is still refused immediately.
    assert_eq!(crate::fs::open_regular_reader(&alias).unwrap_err().code(), "open_database_inode");
    let (closed_tx, closed_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let closer = std::thread::spawn(move || {
        install(move |point| {
            if point == "db_closed_before_guard" {
                closed_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        });
        db.close().unwrap();
    });
    closed_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    // Start a raw opener on the same inode while `closer` is paused between sqlite3_close and guard drop.
    let alias_for_reader = alias.clone();
    let reader = std::thread::spawn(move || crate::fs::open_regular_reader(&alias_for_reader).map(drop));
    // Give `reader` time to enter the close barrier before letting `closer` release its InodeGuard.
    std::thread::sleep(Duration::from_millis(20));
    release_tx.send(()).unwrap();
    closer.join().unwrap();
    reader.join().unwrap().unwrap();
}

#[test]
fn raw_close_in_flight_does_not_spuriously_reject_reopened_database() {
    // Between LeasedFile closing its fd and RawGuard::drop() clearing STATE.raw,
    // an incoming SQLite open on that path/inode waits for the finishing close instead
    // of failing with a spurious RawFileInUse.
    let d = temp();
    let path = DbPath::new(d.path().join("reopened.sqlite")).unwrap();
    drop(open_rw(&path, &OpenOptions::python_shared()).unwrap());
    let raw = crate::fs::open_regular_reader(path.as_path()).unwrap();
    // While held open (not dropping), SQLite open is refused immediately.
    assert_eq!(open_rw(&path, &OpenOptions::python_shared()).unwrap_err().code(), "raw_file_in_use");
    let (closed_tx, closed_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let closer = std::thread::spawn(move || {
        install(move |point| {
            if point == "raw_closed_before_lease" {
                closed_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        });
        drop(raw);
    });
    closed_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let p = path.clone();
    let opener = std::thread::spawn(move || open_rw(&p, &OpenOptions::python_shared()).map(drop));
    std::thread::sleep(Duration::from_millis(20));
    release_tx.send(()).unwrap();
    closer.join().unwrap();
    opener.join().unwrap().unwrap();
}

#[test]
fn switching_wal_to_delete_releases_unlinked_shm_inode() {
    // A real WAL `-shm` companion present when opening a database with JournalMode::Delete
    // is unlinked by SQLite when the journal mode switches away from WAL. Retaining that
    // freed `-shm` inode in STATE.db would spuriously reject any unrelated new file that
    // later reuses the same inode while the database handle stays open.
    use std::os::unix::fs::PermissionsExt;

    let d = temp();
    let src = d.path().join("wal-src.sqlite");
    let copy = DbPath::new(d.path().join("switch.sqlite")).unwrap();
    {
        // Hold a raw rusqlite WAL connection open while copying its main/-wal/-shm files
        // to model a database left with WAL companions (e.g., after an abrupt stop).
        let conn = crate::rusqlite::Connection::open(&src).unwrap();
        conn.pragma_update(None, "journal_mode", "wal").unwrap();
        conn.execute_batch("CREATE TABLE t(x INTEGER); INSERT INTO t VALUES(1);").unwrap();
        for suffix in ["", "-wal", "-shm"] {
            let from = Path::new(&format!("{}{suffix}", src.display())).to_path_buf();
            let to = Path::new(&format!("{}{suffix}", copy.as_path().display())).to_path_buf();
            std::fs::copy(&from, &to).unwrap();
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let shm = copy.companion("-shm");
    let shm_inode = crate::fs::inode_of(&std::fs::symlink_metadata(&shm).unwrap());

    let delete_opts = OpenOptions { journal_mode: crate::JournalMode::Delete, ..OpenOptions::python_shared() };
    let db = open_rw(&copy, &delete_opts).unwrap();
    assert!(!shm.exists(), "SQLite unlinked -shm after switching to DELETE");
    assert!(!crate::registry::is_open(shm_inode), "unlinked -shm inode must not stay pinned");
    assert!(crate::registry::is_open(db.inode()), "main database inode stays protected");
    db.close().unwrap();
}
