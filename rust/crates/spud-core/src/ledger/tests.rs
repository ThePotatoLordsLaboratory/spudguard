use super::*;
use crate::testutil::*;
#[test]
fn ledger_detects_tamper_and_read_only_cannot_append() {
    let d = dir();
    let p = d.path().join("ledger.sqlite");
    let mut l = Ledger::open(&p).unwrap();
    l.add("accepted", &Value::from("fixture")).unwrap();
    l.verify(Deadline::NONE).unwrap();
    let mut ro = Ledger::open_read_only(&p).unwrap();
    assert_eq!(ro.add("x", &Value::Null).unwrap_err().code(), "read_only_connection");
    drop(ro);
    l.db().execute("UPDATE entries SET body='null' WHERE seq=1", []).unwrap();
    assert!(l.verify(Deadline::NONE).is_err());
}
#[test]
fn sealed_ledger_prefix_survives_reopen_and_detects_tail_truncation() {
    let d = dir();
    let p = d.path().join("ledger.sqlite");
    let mut l = Ledger::open(&p).unwrap();
    for n in 0..8 {
        l.add("accepted", &Value::from(n)).unwrap();
    }
    let mut archive = LedgerArchive::open(&mut l, Deadline::NONE).unwrap();
    archive.set_limits(HistoryLimits::default());
    archive.set_fault(None);
    let part = archive.prepare(&mut l, 4, 2, Deadline::NONE).unwrap().unwrap();
    let sealed = archive.seal(&mut l, part.sha256.as_str(), now(1000.), Deadline::NONE).unwrap();
    assert_eq!(sealed.records, 4);
    l.add("failure", &Value::from("retained")).unwrap();
    l.verify(Deadline::NONE).unwrap();
    drop(l);
    let l = Ledger::open(&p).unwrap();
    l.verify(Deadline::NONE).unwrap();
    l.db().execute("DELETE FROM entries WHERE seq=(SELECT max(seq) FROM entries)", []).unwrap();
    assert!(l.verify(Deadline::NONE).is_err());
}
/// `arrays` nested empty arrays (strict-parse depth `arrays`).
fn nested(arrays: usize) -> Value {
    let mut v = Value::Array(Vec::new());
    for _ in 1..arrays {
        v = Value::Array(vec![v]);
    }
    v
}
#[test]
fn append_refuses_a_body_that_verification_cannot_read_back() {
    let d = dir();
    let p = d.path().join("ledger.sqlite");
    let mut l = Ledger::open(&p).unwrap();
    l.add("accepted", &Value::from("fixture")).unwrap();
    // Depth 513: well inside the 1 MiB body cap, one level past the verifier's depth 512.
    assert_eq!(l.add("model_reply", &nested(513)).unwrap_err().code(), "ledger_record_limit");
    let summary = l.verify(Deadline::NONE).unwrap();
    assert_eq!(summary.seq, 1);
    // Depth 512 is the verifier's own limit: appended, verified, and the ledger reopens.
    l.add("model_reply", &nested(512)).unwrap();
    assert_eq!(l.verify(Deadline::NONE).unwrap().seq, 2);
    drop(l);
    let l = Ledger::open(&p).unwrap();
    assert_eq!(l.verify(Deadline::NONE).unwrap().seq, 2);
}

/// A ledger that has reached its page limit can still be drained: the maintenance that makes room
/// (adding the catalog table, sealing a prefix) must not itself need room the ledger no longer has.
#[test]
fn a_full_ledger_can_still_be_opened_for_archive_and_sealed() {
    let d = dir();
    let p = d.path().join("ledger.sqlite");
    let mut l = Ledger::open(&p).unwrap();
    let pragma = |l: &Ledger, name: &str| {
        l.db().query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0)).unwrap()
    };
    // Records stop short of the 64 MiB that `source_path` accepts.
    let room = history::MAX_LEDGER_BYTES as i64 - pragma(&l, "max_page_count") * pragma(&l, "page_size");
    assert!((64 * 1024..=1024 * 1024).contains(&room), "{room}");
    // Stand in for filling 64 MiB: the same refusal, at 64 pages.
    l.db().pragma_update(None, "max_page_count", 64).unwrap();
    for size in [3000, 1] {
        while l.add("accepted", &Value::from("x".repeat(size))).is_ok() {}
    }
    assert_eq!(pragma(&l, "page_count"), 64);
    let archive = LedgerArchive::open(&mut l, Deadline::NONE).unwrap();
    let part = archive.prepare(&mut l, 1000, 1, Deadline::NONE).unwrap().unwrap();
    archive.seal(&mut l, part.sha256.as_str(), now(1000.), Deadline::NONE).unwrap();
    l.add("accepted", &Value::from("y".repeat(3000))).unwrap();
    l.verify(Deadline::NONE).unwrap();
}

/// Sealing a ledger that is full to the last page of its tail, reserve included (Python's writer
/// keeps none), when the catalog's own page is full too: the catalog row needs pages that only the
/// sealed records can give up, so they must go first.
#[test]
fn a_seal_at_the_page_ceiling_uses_the_pages_of_the_records_it_removes() {
    const CEILING: i64 = 128;
    let d = dir();
    let p = d.path().join("ledger.sqlite");
    let mut l = Ledger::open(&p).unwrap();
    let archive = LedgerArchive::open(&mut l, Deadline::NONE).unwrap();
    let pragma = |l: &Ledger, name: &str| {
        l.db().query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0)).unwrap()
    };
    // Stand in for 64 MiB: the same bound, at 128 pages.
    l.tail_bytes = u64::try_from(CEILING * pragma(&l, "page_size")).unwrap();
    for parts in 0..40 {
        // Full: every page of the tail is in use, and the next one is refused.
        l.db().pragma_update(None, "max_page_count", CEILING).unwrap();
        for size in [3000, 1] {
            while l.add("accepted", &Value::from("x".repeat(size))).is_ok() {}
        }
        assert_eq!((pragma(&l, "page_count"), pragma(&l, "freelist_count")), (CEILING, 0));

        // A catalog row like the one `seal` inserts, tried before any record is removed.
        let part = archive.prepare(&mut l, 4, 1, Deadline::NONE).unwrap().unwrap();
        let tx = l.db_mut().immediate().unwrap();
        let first = tx.execute(
            "INSERT INTO ledger_parts VALUES(?1,?2,?3,?4,?5,?6,?7,1000.5)",
            (
                part.sha256.as_str(),
                part.bytes,
                part.records,
                part.first_seq,
                part.last_seq,
                part.previous.as_str(),
                part.final_hash.as_str(),
            ),
        );
        drop(tx);
        let refused = first.is_err_and(|e| e.sqlite_error_code() == Some(spud_store::rusqlite::ErrorCode::DiskFull));

        let sealed = archive.seal(&mut l, part.sha256.as_str(), now(1000.5), Deadline::NONE);
        assert_eq!(sealed.map(|s| s.status).map_err(|e| e.code()), Ok(SealStatus::Sealed), "after {parts} parts");
        assert!(pragma(&l, "page_count") <= CEILING);
        if refused {
            l.verify(Deadline::NONE).unwrap();
            return;
        }
    }
    panic!("the catalog row always fitted: the order of the seal was not put to the test");
}
