//! Digest baseline for explicitly configured files. Updates happen only after
//! evidence admission, preserving replay when the sink is full or unavailable.
use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, EventSink, Route, Source},
    fim::Snapshot,
};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
pub fn observe(
    db: &Connection,
    sink: &mut dyn EventSink,
    id: &str,
    snapshot: &Snapshot,
    now_ms: i64,
) -> Result<bool, AgentError> {
    observe_scoped(db, sink, id, None, snapshot, now_ms)
}
/// An explicit root is retained in the event without disclosing filesystem paths.
pub fn observe_scoped(
    db: &Connection,
    sink: &mut dyn EventSink,
    id: &str,
    root_id: Option<&str>,
    snapshot: &Snapshot,
    now_ms: i64,
) -> Result<bool, AgentError> {
    if let Some(root) = root_id {
        spud_proto::types::text::label(root, 48)?;
    }
    spud_proto::types::text::label(id, 80)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS fim_digest_baseline(id TEXT PRIMARY KEY,sha256 TEXT NOT NULL,version INTEGER NOT NULL,updated_ms INTEGER NOT NULL);")?;
    let fingerprint = spud_proto::digest::digest_map(&Map::from([
        ("sha256".into(), Value::from(snapshot.sha256.as_str())),
        ("mode".into(), Value::from(snapshot.stat.mode)),
        ("uid".into(), Value::from(snapshot.stat.uid)),
        ("gid".into(), Value::from(snapshot.stat.gid)),
        ("device".into(), crate::event::uint(snapshot.stat.dev)),
        ("inode".into(), crate::event::uint(snapshot.stat.ino)),
        ("size".into(), crate::event::uint(snapshot.stat.size)),
        ("mtime_ns".into(), Value::from(snapshot.stat.mtime_ns)),
        ("ctime_ns".into(), Value::from(snapshot.stat.ctime_ns)),
    ]))
    .to_string();
    let old: Option<(String, i64)> = db
        .query_row("SELECT sha256,version FROM fim_digest_baseline WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    if old.as_ref().is_some_and(|x| x.0 == fingerprint) {
        return Ok(false);
    }
    let version = old.as_ref().map_or(0, |x| x.1).checked_add(1).ok_or_else(|| reject("fim_version_overflow"))?;
    let data = Map::from([
        ("file_id".into(), Value::from(id)),
        ("root_id".into(), root_id.map(Value::from).unwrap_or(Value::Null)),
        ("mode".into(), Value::from(snapshot.stat.mode)),
        ("uid".into(), Value::from(snapshot.stat.uid)),
        ("gid".into(), Value::from(snapshot.stat.gid)),
        ("device".into(), crate::event::uint(snapshot.stat.dev)),
        ("inode".into(), crate::event::uint(snapshot.stat.ino)),
        ("nlink".into(), crate::event::uint(snapshot.stat.nlink)),
        ("size".into(), crate::event::uint(snapshot.stat.size)),
        ("mtime_ns".into(), Value::from(snapshot.stat.mtime_ns)),
        ("ctime_ns".into(), Value::from(snapshot.stat.ctime_ns)),
        ("sha256".into(), Value::from(snapshot.sha256.as_str())),
        ("version".into(), Value::from(version)),
        ("fingerprint".into(), Value::from(fingerprint.as_str())),
        ("initial_baseline".into(), Value::Bool(old.is_none())),
        ("content_collected".into(), Value::Bool(false)),
    ]);
    sink.admit(&[AgentEvent::build(Source::Fim, Route::RetainOnly, now_ms, data)?])?;
    db.execute("INSERT INTO fim_digest_baseline VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET sha256=excluded.sha256,version=excluded.version,updated_ms=excluded.updated_ms",params![id,fingerprint,version,now_ms])?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_changes_and_failed_admission_do_not_replace_baseline() {
        let dir = crate::state::testutil::tmpdir();
        let db = crate::state::open_state(dir.path(), 1).unwrap();
        let path = dir.path().join("fixture");
        std::fs::write(&path, b"data").unwrap();
        let mut snapshot = crate::fim::snapshot(&path, 100).unwrap();
        let mut sink = crate::event::MemorySink::with_capacity(10);
        assert!(observe(&db, &mut sink, "file-1", &snapshot, 1).unwrap());
        assert!(!observe(&db, &mut sink, "file-1", &snapshot, 2).unwrap());
        snapshot.stat.mode ^= 0o100;
        let mut full = crate::event::MemorySink::with_capacity(0);
        assert!(observe(&db, &mut full, "file-1", &snapshot, 3).is_err());
        assert!(observe(&db, &mut sink, "file-1", &snapshot, 4).unwrap());
        assert_eq!(sink.len(), 2);
    }
}
