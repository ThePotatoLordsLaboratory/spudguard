use crate::{queue::ReadOnlyQueue, retention::*, testkit::*};
#[test]
fn test_archive_completed_preserves_pending_notifications_and_unresolved() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "done", "needs_review");
    insert(&q, "waiting", "pending");
    insert(&q, "notified", "incomplete");
    q.db.execute("INSERT INTO notifications VALUES('notified','pending')", []).unwrap();
    let cold = d.path().join("archive.sqlite");
    let out = archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).unwrap();
    assert_eq!(out.archived, 1);
    assert!(!out.evidence_deleted);
    let r = ReadOnlyQueue::open(&cold, true).unwrap();
    assert_eq!(r.get("done").unwrap().state.as_str(), Some("needs_review"));
    assert!(r.db().execute("DELETE FROM events", []).is_err());
    assert!(q.db.query_row("SELECT 1 FROM events WHERE id='waiting'", [], |_| Ok(())).is_ok());
    assert!(ReadOnlyQueue::open(&d.path().join("missing.sqlite"), false).is_err());
    assert!(!d.path().join("missing.sqlite").exists());
}
#[test]
fn test_archive_capacity_and_digest_failure_roll_back_both_databases() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "one", "incomplete");
    insert(&q, "two", "needs_review");
    let cold = d.path().join("archive.sqlite");
    assert_eq!(
        archive_completed(&mut q, &cold, 900000., RetentionOptions { max_archived: 1, ..Default::default() })
            .unwrap_err()
            .code(),
        "archive_capacity_preserve_hot_cases"
    );
    q.db.execute("UPDATE events SET body_digest='bad' WHERE id='two'", []).unwrap();
    assert!(archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).is_err());
    assert_eq!(q.db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
    assert_eq!(q.db.query_row("SELECT count(*) FROM archived_events", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    let r = ReadOnlyQueue::open(&cold, true).unwrap();
    assert_eq!(r.db().query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
}
#[test]
fn query_reports_corrupt_records_without_granting_execution() {
    let d = dir();
    let q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "good", "pending");
    insert(&q, "bad", "pending");
    q.db.execute("UPDATE events SET body_digest='bad' WHERE id='bad'", []).unwrap();
    let reader = ReadOnlyQueue::open(q.db.path().as_path(), false).unwrap();
    let page =
        crate::case_query::query_cases(&reader, false, &Default::default(), crate::case_query::Order::Newest, 50, 0)
            .unwrap();
    assert_eq!(page.get("degraded"), Some(&spud_proto::Value::Bool(true)));
    assert_eq!(page.get("cases").unwrap().as_array().unwrap().len(), 2);
}
#[test]
fn state_machine_never_admits_execution() {
    assert!(crate::state::State::finish("investigated", "apply").is_err());
    assert_eq!(crate::state::State::finish("investigated", "none").unwrap(), crate::state::State::NeedsReview);
}
#[test]
fn test_sealed_archive_references_survive_hot_marker_removal() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    let mut e = spud_proto::map_of([("detector_severity", spud_proto::Value::from("high"))]);
    let id = format!("evt-{}", spud_proto::digest::digest_map(&e));
    e.insert("event_id".into(), id.clone().into());
    let body = spud_proto::canonical::to_string(&spud_proto::Value::Object(e.clone()));
    q.db.execute("INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,?2,?3,75,1000,1000,'needs_review')",rusqlite::params![id,body,spud_proto::digest::digest_map(&e).as_str()]).unwrap();
    let cold = d.path().join("archive.sqlite");
    archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).unwrap();
    let mut segments = crate::SegmentStore::open(&d.path().join("archive-segments")).unwrap();
    assert!(segments.catalog_db().is_autocommit());
    let part = segments.prepare(&cold, 900001., None, Some(1000), Some(8 * 1024 * 1024)).unwrap();
    assert_eq!(segments.seal(&mut q, &cold, &part.sha256, 900002., None).unwrap().records, 1);
    assert!(segments.digests_computed() > 0);
    let reader = ReadOnlyQueue::open(&cold, true).unwrap();
    assert_eq!(reader.get(&id).unwrap().state.as_str(), Some("needs_review"));
    assert_eq!(q.db.query_row("SELECT count(*) FROM archived_events", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    let page =
        crate::case_query::query_cases(&reader, true, &Default::default(), crate::case_query::Order::Newest, 50, 0)
            .unwrap();
    assert_eq!(page.get("total").and_then(|v| v.as_number()).and_then(|n| n.as_i64()), Some(1));
}
/// Ported from test_retention.py::test_archive_insert_failure_rolls_back_and_preserves_hot_case.
#[test]
fn test_archive_insert_failure_rolls_back_and_preserves_hot_case() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "fixture", "needs_review");
    let cold = d.path().join("archive.sqlite");
    archive_completed(&mut q, &cold, 1001., RetentionOptions::default()).unwrap();
    let db = spud_store::open_rw(&spud_store::DbPath::new(&cold).unwrap(), &spud_store::OpenOptions::python_shared())
        .unwrap();
    db.execute_batch("CREATE TRIGGER fail_archive BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'fixture'); END")
        .unwrap();
    drop(db);
    assert!(archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).is_err());
    assert_eq!(q.db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    assert_eq!(q.db.query_row("SELECT count(*) FROM archived_events", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
}
/// Ported from test_retention.py::test_pressure_does_not_hide_recent_higher_severity_or_file_cases.
#[test]
fn test_pressure_does_not_hide_recent_higher_severity_or_file_cases() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    q.max_events = 2;
    insert(&q, "high", "needs_review");
    insert(&q, "unresolved", "pending");
    let cold = d.path().join("archive.sqlite");
    let out =
        archive_completed(&mut q, &cold, 2000., RetentionOptions { pressure: true, ..Default::default() }).unwrap();
    assert!(out.pressure);
    assert_eq!(out.archived, 0);
    assert_eq!(q.db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
}
#[test]
fn test_same_source_context_never_crosses_gateway_tuple_or_time_boundary() {
    use spud_proto::Value;
    fn event(id: &str, t: i64, dest: &str) -> spud_proto::Map {
        spud_proto::map_of([
            ("event_id", Value::from(id)),
            ("observed_at", t.into()),
            ("source_format", "wazuh-alert".into()),
            ("provenance", "verified_local_manager_file".into()),
            ("collector_id", "fixture".into()),
            (
                "source_metadata",
                Value::Object(spud_proto::map_of([
                    ("agent_id_claim", "001"),
                    ("manager_name_claim", "fixture-manager"),
                ])),
            ),
            ("category", "defense_flow".into()),
            ("src_ip", "192.0.2.1".into()),
            ("dst_ip", dest.into()),
            ("src_port", 1234.into()),
            ("dst_port", 443.into()),
            ("transport", "tcp".into()),
        ])
    }
    let seed = event("seed", 2000, "192.0.2.2");
    let d = dir();
    let q = queue(&d.path().join("queue.sqlite"));
    let good = event("good", 1990, "192.0.2.2");
    for e in [
        good.clone(),
        event("other", 1999, "192.0.2.3"),
        event("old", 1099, "192.0.2.2"),
        event("future", 2001, "192.0.2.2"),
    ] {
        let id = e.get("event_id").unwrap().as_str().unwrap();
        q.db.execute("INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,?2,?3,25,1000,1000,'pending')",rusqlite::params![id,spud_proto::canonical::to_string(&Value::Object(e.clone())),spud_proto::digest::digest_map(&e).as_str()]).unwrap();
    }
    q.db.execute("INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES('corrupt-unrelated','bad','bad',25,1000,1000,'pending')",[]).unwrap();
    let reader = ReadOnlyQueue::open(q.db.path().as_path(), false).unwrap();
    let context = crate::correlation::related(&reader, &seed).unwrap();
    assert_eq!(context, vec![Value::Object(good)]);
    let mut spoofed = seed.clone();
    spoofed.insert("provenance".into(), "operator_import_unverified".into());
    assert!(crate::correlation::related(&reader, &spoofed).unwrap().is_empty());
}
/// The pressure rule is bound to the site's collector; an unconfigured install matches nothing.
#[test]
fn pressure_eligibility_requires_the_configured_collector() {
    use spud_proto::Value;
    let event = serde_json::json!({
        "source_format": "wazuh-alert", "collector_id": "collector.example.test",
        "provenance": "verified_local_manager_file", "detector_severity": "low", "detector_severity_raw": 3,
        "signature_id": "5715", "action": "observed",
        "source_metadata": {"agent_id_claim": "005", "manager_name_claim": "manager.example.test"}
    });
    let event = Value::try_from(event).unwrap();
    assert!(pressure_eligible(&event, "collector.example.test"));
    assert!(!pressure_eligible(&event, "other.example.test"));
    assert!(!pressure_eligible(&event, ""));
    assert!(RetentionOptions::default().pressure_collector.is_empty());
}

#[test]
fn case_projections_neutralize_control_and_direction_characters() {
    use spud_proto::Value;
    // Text from a watched machine is shown as stored, except that characters which hide text
    // or change its reading order are shown as U+FFFD; the limit counts characters as before.
    let shown = |s: &str, limit| crate::cases::scalar(Some(&Value::from(s)), limit);
    assert_eq!(shown("sshd: login\u{202e}nimda", 240), Value::from("sshd: login\u{fffd}nimda"));
    assert_eq!(shown("a\u{200b}b\u{2066}c\u{0085}d\u{2028}e", 240), Value::from("a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e"));
    assert_eq!(shown("café — naïve 日本", 240), Value::from("café — naïve 日本"));
    assert_eq!(shown("line one\n\tline two\r", 240), Value::from("line one\n\tline two\u{fffd}"));
    assert_eq!(shown("abc\u{202e}def", 4), Value::from("abc\u{fffd}"));
    assert_eq!(crate::cases::scalar(Some(&Value::from(7)), 240), Value::from(7));
}

/// A cold archive that could not be put in its rollback journal is let go of again: the next
/// pass, once the cause is gone, works, and nothing is lost meanwhile.
#[test]
fn a_failed_archive_attach_does_not_stop_every_later_pass() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "fixture", "needs_review");
    let cold = d.path().join("archive.sqlite");
    archive_completed(&mut q, &cold, 1001., RetentionOptions::default()).unwrap();
    // Another connection keeps the archive in write-ahead mode, which cannot then be left.
    let other = rusqlite::Connection::open(&cold).unwrap();
    other.execute_batch("PRAGMA journal_mode=wal; BEGIN; SELECT count(*) FROM events;").unwrap();
    assert!(archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).is_err());
    let attached = |q: &crate::queue::QueueDb| {
        q.db.query_row("SELECT count(*) FROM pragma_database_list WHERE name='cold'", [], |r| r.get::<_, i64>(0)).unwrap()
    };
    assert_eq!(attached(&q), 0, "the archive stayed attached");
    assert_eq!(q.db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    drop(other);
    let out = archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).unwrap();
    assert_eq!((out.archived, attached(&q)), (1, 0));
    assert_eq!(ReadOnlyQueue::open(&cold, true).unwrap().get("fixture").unwrap().state.as_str(), Some("needs_review"));
}

/// Text that is not UTF-8 is a damaged record, shown as one beside the readable ones.
#[test]
fn a_record_with_unreadable_text_does_not_hide_the_readable_ones() {
    use spud_proto::Value;
    let d = dir();
    let q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "good", "pending");
    insert(&q, "bad", "pending");
    q.db.execute("UPDATE events SET body=CAST(x'7bff7d' AS TEXT) WHERE id='bad'", []).unwrap();
    let reader = ReadOnlyQueue::open(q.db.path().as_path(), false).unwrap();
    let e = reader.get("bad").unwrap_err();
    assert_eq!((e.code(), e.is_integrity()), ("invalid_sqlite_text", true));
    let page =
        crate::case_query::query_cases(&reader, false, &Default::default(), crate::case_query::Order::Newest, 50, 0)
            .unwrap();
    assert_eq!(page.get("degraded"), Some(&Value::Bool(true)));
    let cases = page.get("cases").unwrap().as_array().unwrap();
    let errors: Vec<_> = cases
        .iter()
        .map(|c| (c.get("event_id").and_then(Value::as_str), c.get("record_error").is_some()))
        .collect();
    assert_eq!(errors, [(Some("bad"), true), (Some("good"), false)]);
}

/// Every catalog row is checked, however many parts there are, not only the first 129.
#[test]
fn a_segment_catalog_is_validated_past_its_first_rows() {
    use crate::segments::{MAX_PARTS, SegmentReader, SegmentStore, validate_catalog};
    let d = dir();
    let at = d.path().join("archive-segments");
    SegmentStore::open(&at).unwrap().close().unwrap();
    let db = rusqlite::Connection::open(at.join("catalog.sqlite")).unwrap();
    let add = |n: i64, records: i64| {
        db.execute(
            "INSERT INTO segments VALUES(?1,4096,?2,?3,1000.0,1001.0,'sealed')",
            rusqlite::params![format!("{n:064x}"), records, "a".repeat(64)],
        )
        .unwrap();
    };
    (0..130).for_each(|n| add(n, 1));
    assert_eq!(validate_catalog(&db, None).unwrap().len(), 130);
    // A part said to hold no records, last in the order.
    add(130, 0);
    assert_eq!(validate_catalog(&db, None).unwrap_err().code(), "segment_catalog_schema");
    assert_eq!(SegmentReader::open(&at, None, None).unwrap_err().code(), "segment_catalog_schema");
    // One part more than there may be.
    db.execute("DELETE FROM segments WHERE records=0", []).unwrap();
    db.execute_batch("BEGIN").unwrap();
    (130..=MAX_PARTS).for_each(|n| add(n, 1));
    db.execute_batch("COMMIT").unwrap();
    assert_eq!(validate_catalog(&db, None).unwrap_err().code(), "segment_store_capacity");
}

/// Failure on the second row must preserve the whole batch, including attempts and counters.
#[test]
fn retention_rejects_unrecoverable_rows_and_unacknowledged_moves() {
    for (fixture, expected) in [
        ("UPDATE events SET id='wrong' WHERE id='two'", "archive_evidence_integrity"),
        ("UPDATE events SET id=printf('z%128s','x') WHERE id='two'", "invalid_event_id"),
        ("UPDATE events SET created=-1 WHERE id='two'", "archive_evidence_integrity"),
        ("UPDATE events SET result='[]' WHERE id='two'", "invalid_result"),
        ("UPDATE events SET result=printf('%50000s','x') WHERE id='two'", "result_size_limit"),
        (
            "CREATE TRIGGER skip_marker BEFORE INSERT ON archived_events WHEN NEW.id='two' BEGIN SELECT RAISE(IGNORE); END",
            "archive_readback_integrity",
        ),
        (
            "CREATE TRIGGER skip_move BEFORE DELETE ON events WHEN OLD.id='two' BEGIN SELECT RAISE(IGNORE); END",
            "archive_readback_integrity",
        ),
        (
            "ALTER TABLE notifications ADD COLUMN last_error TEXT; UPDATE notifications SET last_error=printf('%1048400s','x') WHERE event_id='two'",
            "case_size_limit",
        ),
    ] {
        let d = dir();
        let mut q = queue(&d.path().join("queue.sqlite"));
        q.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        insert(&q, "one", "needs_review");
        insert(&q, "two", "incomplete");
        q.db.execute_batch(
            "INSERT INTO notifications VALUES ('one','published'),('two','published');
             INSERT INTO notification_attempts VALUES (1,'one',1000),(2,'two',1000);
             INSERT INTO counters VALUES ('historical_failures',7);",
        )
        .unwrap();
        q.db.execute_batch(fixture).unwrap();
        q.db.execute_batch("COMMIT").unwrap();
        let cold = d.path().join("archive.sqlite");
        let err = archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).unwrap_err();
        assert_eq!(err.code(), expected, "{fixture}");
        assert!(q.db.is_autocommit());
        for table in ["events", "notifications", "notification_attempts"] {
            assert_eq!(crate::sql::query_i64(&q.db, &format!("SELECT count(*) FROM {table}"), []).unwrap(), 2);
        }
        assert_eq!(
            crate::sql::query_i64(&q.db, "SELECT count(*) FROM events WHERE state='incomplete'", []).unwrap(),
            1
        );
        assert_eq!(crate::sql::query_i64(&q.db, "SELECT count(*) FROM archived_events", []).unwrap(), 0);
        assert_eq!(crate::sql::query_i64(&q.db, "SELECT sum(value) FROM counters", []).unwrap(), 7);
        let reader = ReadOnlyQueue::open(&cold, true).unwrap();
        assert_eq!(crate::sql::query_i64(reader.db(), "SELECT count(*) FROM events", []).unwrap(), 0);
    }
}

#[test]
fn retention_source_budget_does_not_skip_an_oversize_row() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "oversize", "incomplete");
    insert(&q, "waiting", "needs_review");
    q.db.execute("UPDATE events SET result=printf('%200000s','x') WHERE id='oversize'", []).unwrap();
    let cold = d.path().join("archive.sqlite");
    let opts = RetentionOptions { limit: 1, ..Default::default() };
    let err = archive_completed(&mut q, &cold, 900000., opts.clone()).unwrap_err();
    assert_eq!(err.code(), "case_size_limit");
    assert_eq!(crate::sql::query_i64(&q.db, "SELECT count(*) FROM events", []).unwrap(), 2);
    q.db.execute("UPDATE events SET result=NULL WHERE id='oversize'", []).unwrap();
    assert_eq!(archive_completed(&mut q, &cold, 900000., opts).unwrap().archived, 1);
    let reader = ReadOnlyQueue::open(&cold, true).unwrap();
    assert_eq!(reader.get("oversize").unwrap().state.as_str(), Some("incomplete"));
    assert_eq!(crate::sql::query_i64(&q.db, "SELECT count(*) FROM events WHERE id='waiting'", []).unwrap(), 1);
}

#[test]
fn retention_rechecks_both_private_files_before_commit() {
    use crate::queue::{HotQueue, QueueDb};
    use std::os::unix::fs::PermissionsExt;

    struct ModeChange<'a> {
        queue: &'a mut QueueDb,
        path: &'a std::path::Path,
    }
    impl HotQueue for ModeChange<'_> {
        fn db_mut(&mut self) -> &mut spud_store::Db {
            self.queue.db_mut()
        }
        fn max_events(&self) -> i64 {
            self.queue.max_events
        }
        fn count(&mut self, name: &str, amount: i64) -> crate::error::Result<()> {
            self.queue.count(name, amount)?;
            // Metadata-only change on a synthetic file after both writes, just before commit.
            std::fs::set_permissions(self.path, std::fs::Permissions::from_mode(0o400))?;
            Ok(())
        }
    }
    let d = dir();
    let main = d.path().join("queue.sqlite");
    let cold = d.path().join("archive.sqlite");
    let mut q = queue(&main);
    insert(&q, "one", "incomplete");
    for path in [&main, &cold] {
        let mut hooked = ModeChange { queue: &mut q, path };
        let result = archive_completed(&mut hooked, &cold, 900000., RetentionOptions::default());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(result.unwrap_err().code(), "file_permissions");
        assert!(q.db.is_autocommit());
        assert_eq!(crate::sql::query_i64(&q.db, "SELECT count(*) FROM events", []).unwrap(), 1);
        assert_eq!(crate::sql::query_i64(&q.db, "SELECT count(*) FROM archived_events", []).unwrap(), 0);
        assert_eq!(crate::sql::query_i64(&q.db, "SELECT count(*) FROM counters", []).unwrap(), 0);
        let reader = ReadOnlyQueue::open(&cold, true).unwrap();
        assert_eq!(crate::sql::query_i64(reader.db(), "SELECT count(*) FROM events", []).unwrap(), 0);
    }
    assert_eq!(archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).unwrap().archived, 1);
}

#[test]
fn archived_reads_bind_the_embedded_identity_and_bound_every_column() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    insert(&q, "one", "incomplete");
    let cold = d.path().join("archive.sqlite");
    archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).unwrap();
    let db = spud_store::open_rw(&spud_store::DbPath::new(&cold).unwrap(), &spud_store::OpenOptions::python_shared())
        .unwrap();
    db.execute("UPDATE events SET id='other'", []).unwrap();
    let row = crate::sql::query_one(&db, "SELECT * FROM events", []).unwrap().unwrap();
    let mut record = crate::sql::row_to_map(&row).unwrap();
    record.remove("record_digest");
    db.execute("UPDATE events SET record_digest=?1", [spud_proto::digest::digest_map(&record).as_str()]).unwrap();
    assert_eq!(archived_case(&db, "other").unwrap_err().code(), "archive_readback_integrity");
    db.execute("UPDATE events SET state=printf('%1048576s','x')", []).unwrap();
    assert_eq!(archived_case(&db, "other").unwrap_err().code(), "case_size_limit");
    drop(db);
    let mut segments = crate::SegmentStore::open(&d.path().join("archive-segments")).unwrap();
    let err = segments.prepare(&cold, 900001., None, Some(1), Some(1024 * 1024)).unwrap_err();
    assert_eq!(err.code(), "case_size_limit");
    assert!(segments.catalog().unwrap().is_empty());
}

#[test]
fn segment_catalog_must_confirm_preparation_and_sealing() {
    let d = dir();
    let mut q = queue(&d.path().join("queue.sqlite"));
    let id = format!("evt-{}", "a".repeat(64));
    insert(&q, &id, "incomplete");
    let cold = d.path().join("archive.sqlite");
    archive_completed(&mut q, &cold, 900000., RetentionOptions::default()).unwrap();
    let mut segments = crate::SegmentStore::open(&d.path().join("archive-segments")).unwrap();
    segments
        .catalog_db()
        .execute_batch("CREATE TRIGGER skip_insert BEFORE INSERT ON segments BEGIN SELECT RAISE(IGNORE); END")
        .unwrap();
    let err = segments.prepare(&cold, 900001., None, Some(1), Some(1024 * 1024)).unwrap_err();
    assert_eq!(err.code(), "segment_catalog_changed");
    assert!(segments.catalog().unwrap().is_empty());
    segments.catalog_db().execute_batch("DROP TRIGGER skip_insert").unwrap();
    let part = segments.prepare(&cold, 900001., None, Some(1), Some(1024 * 1024)).unwrap();
    segments
        .catalog_db()
        .execute_batch("CREATE TRIGGER skip_update BEFORE UPDATE ON segments BEGIN SELECT RAISE(IGNORE); END")
        .unwrap();
    let err = segments.seal(&mut q, &cold, &part.sha256, 900002., None).unwrap_err();
    assert_eq!(err.code(), "segment_catalog_changed");
    assert_eq!(segments.catalog().unwrap().as_slice(), std::slice::from_ref(&part));
    assert_eq!(crate::sql::query_i64(&q.db, "SELECT count(*) FROM archived_events", []).unwrap(), 1);
    assert_eq!(ReadOnlyQueue::open(&cold, true).unwrap().get(&id).unwrap().state.as_str(), Some("incomplete"));
    segments.catalog_db().execute_batch("DROP TRIGGER skip_update").unwrap();
    assert_eq!(segments.seal(&mut q, &cold, &part.sha256, 900003., None).unwrap().records, 1);
    assert_eq!(ReadOnlyQueue::open(&cold, true).unwrap().get(&id).unwrap().state.as_str(), Some("incomplete"));
}
