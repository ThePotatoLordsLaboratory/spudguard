//! Manager commit boundary: ACK only after an atomic durable store operation.
use crate::{
    error::{WireError, ensure},
    ids::DeviceId,
    limits::SessionLimits,
    msg::{CommitAck, Data},
};

/// The store must check contiguous sequence and digest on every replay in one
/// durable transaction. A partial commit, lost ACK or conflict cannot advance
/// its cursor. A successful return means data is fsynced, not evaluated.
pub trait CommitStore {
    fn commit(&mut self, data: &Data) -> Result<CommitAck, WireError>;
}
/// Authenticated TLS device is supplied by the gateway, never by a JSON claim.
pub fn accept(
    store: &mut dyn CommitStore,
    authenticated: DeviceId,
    expected_epoch: i64,
    limits: &SessionLimits,
    data: &Data,
) -> Result<CommitAck, WireError> {
    ensure(data.device.ct_eq(&authenticated), "device_identity_mismatch")?;
    ensure(data.epoch == expected_epoch, "epoch_mismatch")?;
    limits.validate()?;
    data.validate(limits)?;
    ensure(crate::msg::Message::Data(data.clone()).encode()?.len() <= limits.max_batch_bytes as usize, "batch_bytes")?;
    let ack = store.commit(data)?;
    ensure(
        ack.epoch == data.epoch
            && ack.stream == data.stream
            && ack.committed_through >= data.last_seq()
            // Every event is accounted for, and a newly stored one is the stream's last.
            && ack.accepted.checked_add(ack.duplicates) == Some(data.count)
            && (ack.accepted == 0 || ack.committed_through == data.last_seq()),
        "commit_store_invariant",
    )?;
    crate::msg::Message::CommitAck(ack.clone()).validate_shape()?;
    Ok(ack)
}

#[cfg(feature = "store")]
pub struct SqliteCommitStore<'a> {
    db: &'a spud_store::Db,
    max_records: i64,
    max_bytes: i64,
}
#[cfg(feature = "store")]
impl<'a> SqliteCommitStore<'a> {
    pub fn new(db: &'a spud_store::Db, max_records: i64, max_bytes: i64) -> Result<Self, WireError> {
        ensure(
            (1..=100_000).contains(&max_records) && (16_384..=64 * 1024 * 1024).contains(&max_bytes),
            "wire_store_budget",
        )?;
        let store = Self { db, max_records, max_bytes };
        store.initialize()?;
        Ok(store)
    }
    /// Rust-owned gateway evidence store only; not a Python queue.
    pub fn initialize(&self) -> Result<(), WireError> {
        self.db.execute_batch("CREATE TABLE IF NOT EXISTS wire_records(device TEXT NOT NULL,epoch INTEGER NOT NULL,stream TEXT NOT NULL,seq INTEGER NOT NULL,sha256 TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(device,epoch,stream,seq));CREATE TABLE IF NOT EXISTS wire_cursors(device TEXT NOT NULL,epoch INTEGER NOT NULL,stream TEXT NOT NULL,seq INTEGER NOT NULL,PRIMARY KEY(device,epoch,stream));")
            .map_err(|_|WireError::Store("wire_store_failure"))
    }
}
#[cfg(feature = "store")]
impl CommitStore for SqliteCommitStore<'_> {
    fn commit(&mut self, data: &Data) -> Result<CommitAck, WireError> {
        use spud_store::rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
        data.validate(&SessionLimits::default())?;
        let work = || -> Result<CommitAck, WireError> {
            let tx = Transaction::new_unchecked(self.db, TransactionBehavior::Immediate)
                .map_err(|_| WireError::Store("wire_store_failure"))?;
            let key = (data.device.to_string(), data.epoch, data.stream.as_str());
            let mut through: i64 = tx
                .query_row(
                    "SELECT seq FROM wire_cursors WHERE device=?1 AND epoch=?2 AND stream=?3",
                    params![key.0, key.1, key.2],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| WireError::Store("wire_store_failure"))?
                .unwrap_or(0);
            // Records are only ever added with their cursor, so the cursor is the last record.
            // One ahead of it would acknowledge, and so delete, records that were never stored.
            let last: i64 = tx
                .query_row(
                    "SELECT coalesce(max(seq),0) FROM wire_records WHERE device=?1 AND epoch=?2 AND stream=?3",
                    params![key.0, key.1, key.2],
                    |r| r.get(0),
                )
                .map_err(|_| WireError::Store("wire_store_failure"))?;
            ensure(last == through && through <= crate::limits::MAX_SEQUENCE, "wire_store_integrity")?;
            let (mut records, mut stored_bytes): (i64, i64) = tx
                .query_row("SELECT count(*),coalesce(sum(length(body)),0) FROM wire_records", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .map_err(|_| WireError::Store("wire_store_failure"))?;
            let mut accepted = 0;
            let mut duplicates = 0;
            for event in &data.events {
                let old:Option<(String,Vec<u8>)>=tx.query_row("SELECT sha256,substr(body,1,16385) FROM wire_records WHERE device=?1 AND epoch=?2 AND stream=?3 AND seq=?4",params![key.0,key.1,key.2,event.seq],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|_|WireError::Store("wire_store_failure"))?;
                if let Some((old, body)) = old {
                    ensure(
                        body.len() <= crate::limits::MAX_EVENT_BYTES
                            && spud_proto::digest::sha256_hex(&body).as_str() == old,
                        "wire_store_integrity",
                    )?;
                    ensure(old == event.sha256.as_str(), "replay_conflict")?;
                    duplicates += 1;
                    continue;
                }
                ensure(event.seq == through + 1, "sequence_gap")?;
                let bytes = event.record.canonical_bytes(crate::limits::MAX_EVENT_BYTES)?;
                records = records.saturating_add(1);
                stored_bytes = stored_bytes.saturating_add(bytes.len() as i64);
                ensure(records <= self.max_records && stored_bytes <= self.max_bytes, "wire_store_full")?;
                tx.execute(
                    "INSERT INTO wire_records VALUES(?1,?2,?3,?4,?5,?6)",
                    params![key.0, key.1, key.2, event.seq, event.sha256.as_str(), bytes],
                )
                .map_err(|_| WireError::Store("wire_store_failure"))?;
                through = event.seq;
                accepted += 1;
            }
            tx.execute("INSERT INTO wire_cursors VALUES(?1,?2,?3,?4) ON CONFLICT(device,epoch,stream) DO UPDATE SET seq=excluded.seq",params![key.0,key.1,key.2,through]).map_err(|_|WireError::Store("wire_store_failure"))?;
            tx.commit().map_err(|_| WireError::Store("wire_store_failure"))?;
            Ok(CommitAck {
                stream: data.stream.clone(),
                epoch: data.epoch,
                committed_through: through,
                accepted,
                duplicates,
            })
        };
        work()
    }
}

#[cfg(all(test, feature = "store"))]
mod tests {
    use super::*;
    #[test]
    fn replay_conflict_gap_and_transaction_failure_do_not_ack_or_advance() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = spud_store::DbPath::new(dir.path().join("wire.db")).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        let mut store = SqliteCommitStore::new(&db, 100, 1024 * 1024).unwrap();
        let data = crate::msg::tests::batch(1, 2);
        assert_eq!(accept(&mut store, data.device, 1, &Default::default(), &data).unwrap().accepted, 2);
        assert_eq!(accept(&mut store, data.device, 1, &Default::default(), &data).unwrap().duplicates, 2);
        let mut conflict = data.clone();
        conflict.events.first_mut().unwrap().record.observed_ms += 1;
        let event = conflict.events.first_mut().unwrap();
        event.sha256 = spud_proto::digest::sha256_hex(&event.record.canonical_bytes(16 * 1024).unwrap());
        assert_eq!(
            accept(&mut store, data.device, 1, &Default::default(), &conflict).unwrap_err().code(),
            "replay_conflict"
        );
        let gap = crate::msg::tests::batch(4, 1);
        assert_eq!(accept(&mut store, data.device, 1, &Default::default(), &gap).unwrap_err().code(), "sequence_gap");
        db.execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON wire_records BEGIN SELECT RAISE(ABORT,'fixture'); END;",
        )
        .unwrap();
        assert!(accept(&mut store, data.device, 1, &Default::default(), &crate::msg::tests::batch(3, 1)).is_err());
        let cursor: i64 = db.query_row("SELECT seq FROM wire_cursors", [], |r| r.get(0)).unwrap();
        assert_eq!(cursor, 2);
    }

    #[test]
    fn capacity_identity_and_stored_digest_fail_without_advancing_cursor() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = spud_store::DbPath::new(dir.path().join("fixture.db")).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        let mut store = SqliteCommitStore::new(&db, 1, 16384).unwrap();
        let data = crate::msg::tests::batch(1, 2);
        assert_eq!(
            accept(&mut store, data.device, 1, &Default::default(), &data).unwrap_err().code(),
            "wire_store_full"
        );
        let rows: i64 = db.query_row("SELECT count(*) FROM wire_records", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0);
        let data = crate::msg::tests::batch(1, 1);
        assert_eq!(
            accept(&mut store, DeviceId::from_bytes([9; 32]), 1, &Default::default(), &data).unwrap_err().code(),
            "device_identity_mismatch"
        );
        accept(&mut store, data.device, 1, &Default::default(), &data).unwrap();
        db.execute("UPDATE wire_records SET body=?1", [b"corrupt".as_slice()]).unwrap();
        assert_eq!(
            accept(&mut store, data.device, 1, &Default::default(), &data).unwrap_err().code(),
            "wire_store_integrity"
        );
    }

    /// A cursor ahead of the stored records would acknowledge records that were never stored,
    /// and the sensor would delete its only copy; one behind them would take an old mark for new.
    #[test]
    fn a_cursor_that_disagrees_with_the_records_is_refused_and_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = spud_store::DbPath::new(dir.path().join("fixture.db")).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        let mut store = SqliteCommitStore::new(&db, 100, 1024 * 1024).unwrap();
        let data = crate::msg::tests::batch(1, 2);
        let next = crate::msg::tests::batch(3, 1);
        store.commit(&data).unwrap();
        for cursor in [i64::MIN, -1, 0, 1, 3, 9, crate::limits::MAX_SEQUENCE, i64::MAX] {
            db.execute("UPDATE wire_cursors SET seq=?1", [cursor]).unwrap();
            for batch in [&data, &next] {
                assert_eq!(store.commit(batch).unwrap_err().code(), "wire_store_integrity", "{cursor}");
            }
            let kept: i64 = db.query_row("SELECT seq FROM wire_cursors", [], |r| r.get(0)).unwrap();
            assert_eq!(kept, cursor);
        }
        db.execute("DELETE FROM wire_cursors", []).unwrap();
        assert_eq!(store.commit(&data).unwrap_err().code(), "wire_store_integrity");
        let rows: i64 = db.query_row("SELECT count(*) FROM wire_records", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 2);
        // Agreeing on a sequence the protocol does not have is no better.
        db.execute("INSERT INTO wire_cursors VALUES(?1,1,'journal',?2)", (data.device.to_string(), i64::MAX)).unwrap();
        db.execute("UPDATE wire_records SET seq=?1 WHERE seq=2", [i64::MAX]).unwrap();
        for batch in [&data, &next] {
            assert_eq!(store.commit(batch).unwrap_err().code(), "wire_store_integrity");
        }
        db.execute("UPDATE wire_records SET seq=2 WHERE seq=?1", [i64::MAX]).unwrap();
        db.execute("DELETE FROM wire_cursors", []).unwrap();
        // Put right, the stream goes on from where it was.
        db.execute("INSERT INTO wire_cursors VALUES(?1,1,'journal',2)", [data.device.to_string()]).unwrap();
        assert_eq!(store.commit(&data).unwrap().duplicates, 2);
        assert_eq!(store.commit(&next).unwrap().committed_through, 3);
        // Another device, epoch or stream keeps a cursor of its own.
        let mut other = data.clone();
        other.epoch = 2;
        assert_eq!(store.commit(&other).unwrap().accepted, 2);
        other.device = DeviceId::from_bytes([9; 32]);
        assert_eq!(store.commit(&other).unwrap().accepted, 2);
        other.stream = crate::ids::StreamName::control();
        assert_eq!(store.commit(&other).unwrap().accepted, 2);
    }

    /// A batch half delivered before is completed, never shortened; a hole is never skipped.
    #[test]
    fn overlapping_and_reordered_batches_keep_the_mark_contiguous() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = spud_store::DbPath::new(dir.path().join("fixture.db")).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::rust_owned()).unwrap();
        let mut store = SqliteCommitStore::new(&db, 100, 1024 * 1024).unwrap();
        let mut send = |first, n| {
            let data = crate::msg::tests::batch(first, n);
            accept(&mut store, data.device, 1, &Default::default(), &data)
                .map(|a| (a.committed_through, a.accepted, a.duplicates))
                .map_err(|e| e.code())
        };
        assert_eq!(send(2, 2), Err("sequence_gap"));
        assert_eq!(send(1, 3), Ok((3, 3, 0)));
        assert_eq!(send(2, 4), Ok((5, 2, 2)));
        assert_eq!(send(1, 2), Ok((5, 0, 2)));
        assert_eq!(send(7, 1), Err("sequence_gap"));
        assert_eq!(send(crate::limits::MAX_SEQUENCE, 1), Err("sequence_gap"));
        assert_eq!(send(6, 1), Ok((6, 1, 0)));
    }
}
