//! Rust-owned candidate desk. This does not migrate or open Python operator databases.
//! Authentication belongs to the caller. Stored plans and approvals never grant executor authority.
use crate::ResponseError;
use spud_proto::{Rejected, Sha256Hex, Value};
use spud_store::Db;

pub struct ResponseDesk<'a> {
    db: &'a mut Db,
}
impl<'a> ResponseDesk<'a> {
    /// Only a Rust-owned DB may be supplied. No live DB paths are opened here.
    pub fn new(db: &'a mut Db) -> Result<Self, ResponseError> {
        db.execute_batch("CREATE TABLE IF NOT EXISTS response_candidates_v1(id TEXT PRIMARY KEY, actor TEXT NOT NULL, body BLOB NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0);")?;
        Ok(Self { db })
    }
    pub fn candidate(&mut self, id: &str, actor: &str, body: &Value, now: i64) -> Result<Sha256Hex, ResponseError> {
        spud_proto::types::text::token(id, 120)?;
        spud_proto::types::text::token(actor, 120)?;
        let bytes = spud_proto::canonical::to_vec(body);
        if bytes.len() > 65536 {
            return Err(Rejected::new("plan_capacity").into());
        }
        let digest = spud_proto::digest::digest_value(body);
        let tx = self.db.immediate()?;
        let count: i64 = tx.query_row("SELECT count(*) FROM response_candidates_v1", [], |r| r.get(0))?;
        if count >= 1024 {
            return Err(ResponseError::operator(409, "response_history_capacity"));
        }
        tx.execute(
            "INSERT INTO response_candidates_v1(id,actor,body,digest,expires) VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![
                id,
                actor,
                bytes,
                digest.as_str(),
                now.checked_add(600).ok_or(Rejected::new("invalid_response_time"))?
            ],
        )?;
        tx.commit()?;
        Ok(digest)
    }
    /// Owner session confirmation is a desk record, never a hardware approval.
    pub fn confirm(&mut self, id: &str, actor: &str, expected: &Sha256Hex, now: i64) -> Result<Value, ResponseError> {
        let tx = self.db.immediate()?;
        let row = tx.query_row(
            "SELECT actor,body,digest,expires,approved FROM response_candidates_v1 WHERE id=?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            },
        );
        let (owner, raw, stored, expires, approved) =
            row.map_err(|_| ResponseError::operator(409, "approval_expired_or_changed"))?;
        if owner != actor || approved || now >= expires || stored != expected.as_str() {
            return Err(ResponseError::operator(409, "approval_expired_or_changed"));
        }
        let v =
            spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::MANIFEST).map_err(spud_proto::Error::from)?;
        if spud_proto::digest::digest_value(&v) != *expected {
            return Err(ResponseError::operator(503, "response_record_integrity"));
        }
        tx.execute("UPDATE response_candidates_v1 SET approved=1 WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(v)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    /// Ported invariant from test_response_store.py::test_plan_approval_digest_expiry_replay_and_conflict.
    #[test]
    fn desk_digest_owner_expiry_replay_are_bound() {
        crate::denylist::enable_test_site();
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = spud_store::DbPath::new(d.path().join("desk.sqlite")).unwrap();
        let mut db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        let mut desk = ResponseDesk::new(&mut db).unwrap();
        let value = Value::from("candidate");
        let h = desk.candidate("plan1", "owner", &value, 100).unwrap();
        assert!(desk.confirm("plan1", "other", &h, 101).is_err());
        assert!(desk.confirm("plan1", "owner", &Sha256Hex::zero(), 101).is_err());
        assert_eq!(desk.confirm("plan1", "owner", &h, 101).unwrap(), value);
        assert!(desk.confirm("plan1", "owner", &h, 102).is_err());
        let h = desk.candidate("plan2", "owner", &value, 100).unwrap();
        assert!(desk.confirm("plan2", "owner", &h, 700).is_err());
    }
}
