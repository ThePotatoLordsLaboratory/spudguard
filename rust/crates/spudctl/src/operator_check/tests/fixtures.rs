//! Made-up stores, shared by the unit tests and the command-line tests: one backup archive, and
//! one installation's case stores. Every name in them is invented.
use rusqlite::{Connection, params};
use serde_json::json;
use spud_cases::queue::QueueDb;
use spud_cases::retention::{RetentionOptions, archive_completed};
use spud_cases::{SegmentStore, autoclose::ledger};
use spud_proto::{Sha256Hex, Value, canonical, digest};
use spud_store::{Db, DbPath, OpenOptions};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub fn private_dir(path: PathBuf) -> PathBuf {
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

pub fn private_file(path: PathBuf, bytes: &[u8]) -> PathBuf {
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn database(path: &Path) -> Db {
    spud_store::open_rw(&DbPath::new(path).unwrap(), &OpenOptions::python_shared()).unwrap()
}

/// Inode, mode, both times and the bytes.
type Facts = (u64, u32, i64, i64, i64, i64, Vec<u8>);

/// Everything about a file or a tree that a write would change.
pub fn fingerprint(path: &Path) -> BTreeMap<PathBuf, Facts> {
    let m = fs::symlink_metadata(path).unwrap();
    let bytes = if m.is_file() { fs::read(path).unwrap() } else { Vec::new() };
    let facts = (m.ino(), m.mode(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(), bytes);
    let mut out = BTreeMap::from([(path.to_owned(), facts)]);
    if m.is_dir() {
        for e in fs::read_dir(path).unwrap() {
            out.extend(fingerprint(&e.unwrap().path()));
        }
    }
    out
}

pub fn sha256(path: &Path) -> String {
    digest::sha256_hex(&fs::read(path).unwrap()).to_string()
}

pub fn sql(path: &Path, statement: &str) {
    Connection::open(path).unwrap().execute_batch(statement).unwrap();
}

// ---- a backup ----

/// What a backup job writes of three small stores: the bytes of one bundle.
fn exported(root: &Path) -> Vec<u8> {
    let live = private_dir(root.join("live"));
    let event = Value::Object(spud_proto::map_of([("event_id", "fixture-one"), ("severity", "high")]));
    let q = database(&live.join("queue.sqlite"));
    q.execute_batch(
        "CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,result TEXT);
         CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT,archived REAL);",
    )
    .unwrap();
    q.execute(
        "INSERT INTO events VALUES('fixture-one',?1,?2,NULL)",
        [canonical::to_string(&event), digest::digest_value(&event).to_string()],
    )
    .unwrap();
    let l = database(&live.join("ledger.sqlite"));
    l.execute_batch("CREATE TABLE entries(seq INTEGER PRIMARY KEY,kind TEXT,body TEXT,previous TEXT,hash TEXT);")
        .unwrap();
    let mut previous = Sha256Hex::zero();
    for seq in 1..=3 {
        let body = Value::from(seq);
        let hash = digest::ledger_entry_hash("fixture", &body, &previous);
        l.execute(
            "INSERT INTO entries VALUES(?1,'fixture',?2,?3,?4)",
            params![seq, canonical::to_string(&body), previous.as_str(), hash.as_str()],
        )
        .unwrap();
        previous = hash;
    }
    database(&live.join("archive.sqlite"))
        .execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,record_digest TEXT);")
        .unwrap();
    drop((q, l));
    let mut bytes = Vec::new();
    spud_backup::export::export_snapshot(&mut bytes, &live, root, None, &spud_backup::Budget::default()).unwrap();
    bytes
}

/// A bundle in `root`/vault, and its recorded digest.
pub fn bundle(root: &Path) -> (PathBuf, String) {
    let bytes = exported(root);
    let path = private_file(private_dir(root.join("vault")).join("bundle.tar.gz"), &bytes);
    let digest = sha256(&path);
    (path, digest)
}

/// The same as a received snapshot directory.
pub fn snapshot(root: &Path) -> (PathBuf, String) {
    let bytes = exported(root);
    let vault = private_dir(root.join("vault"));
    let budget = spud_backup::Budget::default();
    let path = spud_backup::bundle::receive_bundle(bytes.as_slice(), &vault, "snapshot", &budget).unwrap();
    let digest = sha256(&path.join("manifest.json"));
    (path, digest)
}

/// Make the manifest agree with the members again, as an honest job would have: the new digest.
pub fn remanifest(snapshot: &Path) -> String {
    let files: serde_json::Map<String, serde_json::Value> = ["queue.sqlite", "ledger.sqlite", "archive.sqlite"]
        .into_iter()
        .map(|n| {
            let path = snapshot.join(n);
            (n.to_owned(), json!({"size": fs::metadata(&path).unwrap().len(), "sha256": sha256(&path)}))
        })
        .collect();
    let manifest = snapshot.join("manifest.json");
    fs::write(&manifest, json!({"schema_version":1,"created_at":1,"files":files}).to_string()).unwrap();
    sha256(&manifest)
}

// ---- an installation ----

const DONE: &str = r#"{"execution":"none","status":"investigated"}"#;
const UNDONE: &str = r#"{"execution":"none","reason":"lease_expired","status":"incomplete"}"#;
/// The time of everything in the stores.
const THEN: f64 = 900_000.0;

/// An event, and the id its content gives it.
fn event(name: &str) -> (String, Value) {
    let mut e = spud_proto::map_of([("detector_severity", Value::from("high")), ("signature", Value::from(name))]);
    let id = digest::event_id_for(&e).to_string();
    e.insert("event_id".into(), Value::from(id.as_str()));
    (id, Value::Object(e))
}

pub fn case_id(name: &str) -> String {
    event(name).0
}

fn put(q: &QueueDb, name: &str, state: &str, result: Option<&str>, updated: f64) {
    let (id, e) = event(name);
    q.db.execute(
        "INSERT INTO events(id,body,body_digest,priority,created,updated,state,result) VALUES(?1,?2,?3,75,1000,?4,?5,?6)",
        params![id, canonical::to_string(&e), digest::digest_value(&e).as_str(), updated, state, result],
    )
    .unwrap();
    q.db.execute("INSERT INTO counters VALUES('accepted_events',1) ON CONFLICT(name) DO UPDATE SET value=value+1", [])
        .unwrap();
}

/// The case stores of one installation.
pub struct Stores(pub PathBuf);

impl Stores {
    /// In `root`/stores: five cases, of which one is sealed, one archived, one waiting, one
    /// reviewed and one incomplete; and five failed notifications.
    pub fn new(root: &Path) -> Self {
        let s = Self(private_dir(root.join("stores")));
        let db = database(&s.queue());
        db.execute_batch(
            "CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT NOT NULL,body_digest TEXT NOT NULL,priority INTEGER NOT NULL,
                 created REAL NOT NULL,updated REAL NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,
                 lease_token TEXT,lease_until REAL,result TEXT);
             CREATE TABLE counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
             CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT NOT NULL,archived REAL NOT NULL);
             CREATE TABLE notifications(event_id TEXT PRIMARY KEY,state TEXT);
             CREATE TABLE notification_attempts(seq INTEGER PRIMARY KEY,event_id TEXT,attempted REAL);
             CREATE TABLE notification_counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);
             INSERT INTO notification_counters VALUES('failed',5);",
        )
        .unwrap();
        let mut q = QueueDb { db, max_events: 100 };
        for name in ["old-1", "old-2"] {
            put(&q, name, "needs_review", Some(DONE), 1000.0);
        }
        let moved = archive_completed(&mut q, &s.archive(), THEN, RetentionOptions::default()).unwrap();
        assert_eq!(moved.archived, 2);
        let mut segments = SegmentStore::open(&s.segments()).unwrap();
        let part = segments.prepare(&s.archive(), THEN, None, Some(1), Some(1024 * 1024)).unwrap();
        assert_eq!(segments.seal(&mut q, &s.archive(), &part.sha256, THEN, None).unwrap().records, 1);
        segments.close().unwrap();
        put(&q, "waiting", "pending", None, THEN);
        put(&q, "reviewed", "needs_review", Some(DONE), THEN);
        put(&q, "unfinished", "incomplete", Some(UNDONE), THEN);
        ledger::prepare_ledger_file(&DbPath::new(s.closings()).unwrap(), THEN).unwrap();
        s
    }
    pub fn queue(&self) -> PathBuf {
        self.0.join("queue.sqlite")
    }
    pub fn archive(&self) -> PathBuf {
        self.0.join("archive.sqlite")
    }
    pub fn segments(&self) -> PathBuf {
        self.0.join("archive-segments")
    }
    pub fn closings(&self) -> PathBuf {
        self.0.join("closings.sqlite")
    }
    /// The options that name every store.
    pub fn named(&self) -> Vec<String> {
        [("--db", self.queue()), ("--archive-dir", self.0.clone())]
            .into_iter()
            .chain([("--segments-dir", self.segments()), ("--closing-db", self.closings())])
            .flat_map(|(k, v)| [k.to_owned(), v.to_str().unwrap().to_owned()])
            .collect()
    }
}
