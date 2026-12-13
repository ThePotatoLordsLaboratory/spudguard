use crate::queue::QueueDb;
pub fn dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
pub fn queue(path: &std::path::Path) -> QueueDb {
    let db = spud_store::open_rw(&spud_store::DbPath::new(path).unwrap(), &spud_store::OpenOptions::python_shared())
        .unwrap();
    db.execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT NOT NULL,body_digest TEXT NOT NULL,priority INTEGER NOT NULL,created REAL NOT NULL,updated REAL NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,lease_token TEXT,lease_until REAL,result TEXT); CREATE TABLE counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL);CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT NOT NULL,archived REAL NOT NULL);CREATE TABLE notifications(event_id TEXT PRIMARY KEY,state TEXT);CREATE TABLE notification_attempts(seq INTEGER PRIMARY KEY,event_id TEXT,attempted REAL);").unwrap();
    QueueDb { db, max_events: 100 }
}
pub fn insert(q: &QueueDb, id: &str, state: &str) {
    let e = spud_proto::Value::Object(spud_proto::map_of([
        ("event_id", spud_proto::Value::from(id)),
        ("detector_severity", spud_proto::Value::from("high")),
    ]));
    q.db.execute(
        "INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,?2,?3,75,1000,1000,?4)",
        rusqlite::params![
            id,
            spud_proto::canonical::to_string(&e),
            spud_proto::digest::digest_value(&e).as_str(),
            state
        ],
    )
    .unwrap();
}
