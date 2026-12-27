//! Isolated real producers, library APIs only. Artifacts retained under overlay.

#[test]
fn msr_repair_preserves_genuine_histories_and_refuses_reported_contradictions() {
    use spud_notify::outbox::{PublishOutcome, claim_batch, finish_batch};
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    // MSR-01: publication cannot precede the first actual request.
    let (_, source, _) = setup(true);
    let mut store = db(&source);
    store.execute("UPDATE notifications SET state='published',published=1", []).unwrap();
    let before = logical(&store);
    assert!(validate_snapshot_queue(&mut store).is_err());
    assert_eq!(before, logical(&store));
    drop(store);
    // MSR-02: a missing first ordinal and a contradictory batch result both refuse.
    for ordinal_gap in [false, true] {
        let (_, source, _) = setup(true);
        let mut store = db(&source);
        let claim = claim_batch(&mut store, NOW as f64).unwrap().unwrap();
        finish_batch(&mut store, &claim, &PublishOutcome::Failed { code: "fixture" }, NOW as f64 + 1.).unwrap();
        validate_snapshot_queue(&mut store).unwrap();
        if ordinal_gap {
            let raw: String =
                store.query_row("SELECT members FROM notification_batches", [], |row| row.get(0)).unwrap();
            let mut members =
                spud_proto::strict::parse(raw.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(8192)).unwrap();
            let spud_proto::Value::Array(items) = &mut members else { panic!("expected batch members") };
            items[0].as_object_mut().unwrap().insert("attempts".into(), 2.into());
            let raw = String::from_utf8(spud_proto::canonical::to_vec(&members)).unwrap();
            store.execute("UPDATE notification_batches SET members=?1", [&raw]).unwrap();
            store.execute("UPDATE notifications SET attempts=2", []).unwrap();
        } else {
            store.execute("UPDATE notification_batches SET state='published',published=?1", [NOW as f64 + 1.]).unwrap();
        }
        let before = logical(&store);
        assert!(validate_snapshot_queue(&mut store).is_err());
        assert_eq!(before, logical(&store));
    }
    // Genuine backward completion remains valid; it must not become a made-up
    // chronological requirement while terminal outcomes are bound.
    let (_, source, _) = setup(true);
    let mut store = db(&source);
    let claim = claim_batch(&mut store, NOW as f64).unwrap().unwrap();
    finish_batch(&mut store, &claim, &PublishOutcome::Accepted { message_id: None }, NOW as f64 - 100.).unwrap();
    validate_snapshot_queue(&mut store).unwrap();
    drop(store);
    // Genuine expired/uncertain retries retain ordinal1..3 and their errors.
    let (_, source, _) = setup(true);
    let mut store = db(&source);
    for seconds in [0., 31., 62.] {
        claim_batch(&mut store, NOW as f64 + seconds).unwrap().unwrap();
        validate_snapshot_queue(&mut store).unwrap();
    }
    assert!(claim_batch(&mut store, NOW as f64 + 93.).unwrap().is_none());
    validate_snapshot_queue(&mut store).unwrap();
    drop(store);
    // MSR-03: different notices each have ordinal1. Only the shared request
    // schedule binds the coherent second request to the first one's spacing.
    let (r, source, _) = setup(true);
    let mut store = db(&source);
    let first = claim_batch(&mut store, NOW as f64).unwrap().unwrap();
    finish_batch(&mut store, &first, &PublishOutcome::Accepted { message_id: None }, NOW as f64 + 1.).unwrap();
    drop(store);
    let bytes = serde_json::to_vec(&serde_json::json!({
        "schema":"spudguard.offline-fixture.v1","collector_id":"offline-test",
        "records":[{"timestamp":NOW,"agent":{"id":"123","name":"unverified"},
        "rule":{"id":"100502","level":12,"description":"Second synthetic signal"},"data":{}}]
    }))
    .unwrap();
    let path = r.join("second.json");
    spud_store::fs::write_private_file_atomic(&path, &bytes).unwrap();
    let fixture = PinnedFixture::load(&path, spud_proto::digest::sha256_hex(&bytes).as_str(), "offline-test").unwrap();
    let mut manager = Manager::open(&source).unwrap();
    manager.replay(&fixture, Timestamp::from_secs(NOW + 30).unwrap()).unwrap();
    drop(manager);
    let mut store = db(&source);
    let second = claim_batch(&mut store, NOW as f64 + 30.).unwrap().unwrap();
    validate_snapshot_queue(&mut store).unwrap();
    store
        .execute(
            "UPDATE notification_batches SET created=?1,lease_until=?2 WHERE id=?3",
            spud_store::rusqlite::params![NOW as f64 + 1., NOW as f64 + 31., &second.batch_id],
        )
        .unwrap();
    store
        .execute(
            "UPDATE notifications SET attempted=?1,lease_until=?2 WHERE batch_id=?3",
            spud_store::rusqlite::params![NOW as f64 + 1., NOW as f64 + 31., &second.batch_id],
        )
        .unwrap();
    store
        .execute(
            "UPDATE notification_attempts SET attempted=?1 WHERE event_id=?2",
            spud_store::rusqlite::params![NOW as f64 + 1., &second.members[0].event_id],
        )
        .unwrap();
    let before = logical(&store);
    assert!(validate_snapshot_queue(&mut store).is_err());
    assert_eq!(before, logical(&store));
    drop(store);
    // MSR-04: a nonblocking flush can expire the budget after all bytes were
    // written; export must return a deadline failure and preserve the snapshot.
    struct Clock(AtomicU64);
    impl spud_backup::Clock for Clock {
        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
        fn wall(&self) -> f64 {
            NOW as f64
        }
    }
    struct LateFlush {
        bytes: Vec<u8>,
        clock: Arc<Clock>,
    }
    impl Write for LateFlush {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.clock.0.store(10, Ordering::SeqCst);
            Ok(())
        }
    }
    let (r, source, _) = setup(false);
    let saved = r.join("snapshot");
    snapshot::capture(&source, &saved, &OfflineManagerVerifier, &Budget::default()).unwrap();
    let original = file_fact(&saved.join("offline-queue.sqlite"));
    let clock = Arc::new(Clock(AtomicU64::new(0)));
    let budget = Budget::until(clock.clone(), std::time::Duration::from_secs(5));
    let mut out = LateFlush { bytes: Vec::new(), clock };
    assert_eq!(
        snapshot::export(&saved, &mut out, &OfflineManagerVerifier, &budget).unwrap_err().code(),
        "manager_snapshot_deadline",
    );
    assert!(!out.bytes.is_empty());
    assert_eq!(original, file_fact(&saved.join("offline-queue.sqlite")));
    snapshot::verify(&saved, &OfflineManagerVerifier, &Budget::default()).unwrap();
}

#[test]
fn r2_real_refusal_history_survives_readonly_validation_and_roundtrip() {
    let (r, source, _) = setup(false);
    let mut manager = Manager::open(&source).unwrap();
    for input in [b"one".as_slice(), b"two", b"two"] {
        assert_eq!(manager.refuse_detector_import(input).unwrap_err().code(), "operator_import_unverified");
    }
    drop(manager);
    let mut store = ro(&source);
    let before = logical(&store);
    validate_snapshot_queue(&mut store).unwrap();
    let (count, first, last): (i64, String, String) = store
        .query_row(
            "SELECT count,first_digest,last_digest FROM detection_refusals WHERE code='operator_import_unverified'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(count, 3);
    assert_eq!(first, spud_proto::digest::sha256_hex(b"one").as_str());
    assert_eq!(last, spud_proto::digest::sha256_hex(b"two").as_str());
    assert_eq!(logical(&store), before);
    drop(store);
    let restored = roundtrip(&source, &r);
    let manager = Manager::open(&restored).unwrap();
    assert_eq!(manager.detection_status().unwrap().get("refusals").and_then(spud_proto::Value::as_u64), Some(3));
}

#[test]
fn r2_refusal_corruption_refuses_without_repair_or_publication() {
    for mutation in [
        "UPDATE detection_refusals SET code='unregistered_refusal'",
        "UPDATE detection_refusals SET count=0",
        "UPDATE detection_refusals SET count=3.5",
        "UPDATE detection_refusals SET first_digest=upper(first_digest)",
        "UPDATE detection_refusals SET last_digest=printf('%064d',0)",
        "UPDATE detection_refusals SET count=9223372036854775807",
        "UPDATE detection_checkpoint SET revision=0",
    ] {
        let (r, source, _) = setup(false);
        let mut manager = Manager::open(&source).unwrap();
        assert!(manager.refuse_detector_import(b"one").is_err());
        drop(manager);
        let mut store = db(&source);
        store.execute(mutation, []).unwrap();
        let before = logical(&store);
        assert!(validate_snapshot_queue(&mut store).is_err(), "{mutation}");
        assert_eq!(logical(&store), before);
        drop(store);
        let target = r.join("invalid-refusal-snapshot");
        assert!(snapshot::capture(&source, &target, &OfflineManagerVerifier, &Budget::default()).is_err());
        assert!(!target.exists());
    }
}

#[test]
fn r2_rehashed_refusal_checkpoint_counts_obey_revision_history() {
    for (field, value) in [("refusals", 1_u64), ("refusals", u64::MAX), ("restarts", u64::MAX)] {
        let (_, source, _) = setup(false);
        let mut manager = Manager::open(&source).unwrap();
        assert!(manager.refuse_detector_import(b"one").is_err());
        assert!(manager.refuse_detector_import(b"two").is_err());
        drop(manager);
        let mut store = db(&source);
        let bytes: Vec<u8> = store.query_row("SELECT body FROM detection_checkpoint", [], |row| row.get(0)).unwrap();
        let mut state = spud_proto::strict::parse(
            &bytes,
            &spud_proto::strict::Limits::with_max_bytes(spudd::durable::MAX_CHECKPOINT_BYTES),
        )
        .unwrap();
        state.as_object_mut().unwrap().insert(field.into(), value.into());
        let bytes = spud_proto::canonical::to_vec(&state);
        store
            .execute(
                "UPDATE detection_checkpoint SET body=?1,digest=?2",
                spud_store::rusqlite::params![&bytes, spud_proto::digest::sha256_hex(&bytes).as_str()],
            )
            .unwrap();
        let before = logical(&store);
        assert!(validate_snapshot_queue(&mut store).is_err(), "{field}:{value}");
        assert_eq!(before, logical(&store));
    }
}

#[test]
fn r2_pure_single_publication_real_transitions_preserve_histories() {
    use spud_notify::outbox::{PublishOutcome, claim_single, finish_single};
    for state in ["leased", "published", "failed", "expired", "backward_completion"] {
        let (r, source, _) = setup(true);
        let mut store = db(&source);
        let first = claim_single(&mut store, NOW as f64).unwrap().unwrap();
        validate_snapshot_queue(&mut store).unwrap();
        match state {
            "leased" => {}
            "published" | "backward_completion" => {
                let time = NOW as f64 + if state == "published" { 1. } else { -100. };
                finish_single(&mut store, &first, &PublishOutcome::Accepted { message_id: None }, time).unwrap();
            }
            "failed" => {
                finish_single(&mut store, &first, &PublishOutcome::Failed { code: "fixture" }, NOW as f64 + 1.)
                    .unwrap();
                validate_snapshot_queue(&mut store).unwrap();
                let second = claim_single(&mut store, NOW as f64 + 61.).unwrap().unwrap();
                finish_single(&mut store, &second, &PublishOutcome::Failed { code: "fixture" }, NOW as f64 + 62.)
                    .unwrap();
                validate_snapshot_queue(&mut store).unwrap();
                let third = claim_single(&mut store, NOW as f64 + 182.).unwrap().unwrap();
                finish_single(&mut store, &third, &PublishOutcome::Failed { code: "fixture" }, NOW as f64 + 183.)
                    .unwrap();
            }
            "expired" => {
                claim_single(&mut store, NOW as f64 + 31.).unwrap().unwrap();
                validate_snapshot_queue(&mut store).unwrap();
                claim_single(&mut store, NOW as f64 + 62.).unwrap().unwrap();
                assert!(claim_single(&mut store, NOW as f64 + 93.).unwrap().is_none());
            }
            _ => unreachable!(),
        }
        let before = logical(&store);
        validate_snapshot_queue(&mut store).unwrap();
        assert_eq!(logical(&store), before);
        store.execute("UPDATE sqlite_sequence SET seq=seq+10 WHERE name='notification_attempts'", []).unwrap();
        validate_snapshot_queue(&mut store).unwrap();
        drop(store);
        roundtrip(&source, &r);
    }
}

#[test]
fn r2_single_request_corruption_and_mixed_modes_remain_refused() {
    use spud_notify::outbox::{PublishOutcome, claim_batch, claim_single, finish_single};
    for mutation in [
        "DELETE FROM notification_attempts",
        "UPDATE notification_attempts SET attempted=attempted+1",
        "UPDATE notifications SET attempts=2",
        "INSERT INTO notification_attempts(event_id,attempted) SELECT event_id,attempted FROM notification_attempts",
        "UPDATE notifications SET lease_until=lease_until+1",
        "UPDATE notifications SET batch_id='batch-00000000000000000000000000000000'",
    ] {
        let (_, source, _) = setup(true);
        let mut store = db(&source);
        claim_single(&mut store, NOW as f64).unwrap().unwrap();
        store.execute(mutation, []).unwrap();
        let before = logical(&store);
        assert!(validate_snapshot_queue(&mut store).is_err(), "{mutation}");
        assert_eq!(logical(&store), before);
    }
    let (_, source, _) = setup(true);
    let mut store = db(&source);
    let first = claim_single(&mut store, NOW as f64).unwrap().unwrap();
    finish_single(&mut store, &first, &PublishOutcome::Failed { code: "fixture" }, NOW as f64 + 1.).unwrap();
    claim_batch(&mut store, NOW as f64 + 61.).unwrap().unwrap();
    let before = logical(&store);
    assert!(validate_snapshot_queue(&mut store).is_err());
    assert_eq!(before, logical(&store));
}

#[test]
fn r2_dedicated_mutable_api_installs_backend_interrupt_without_data_writes() {
    use std::sync::atomic::{AtomicU64, Ordering};
    struct Clock(AtomicU64);
    impl spud_backup::Clock for Clock {
        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::from_millis(self.0.load(Ordering::SeqCst))
        }
        fn wall(&self) -> f64 {
            NOW as f64
        }
    }
    let (_, source, _) = setup(false);
    let mut store = ro(&source);
    let before = logical(&store);
    let clock = Arc::new(Clock(AtomicU64::new(0)));
    let budget = Budget::until(clock.clone(), std::time::Duration::from_millis(10));
    spudd::backup_state::validate_snapshot_queue_with_budget(&mut store, &budget).unwrap();
    assert_eq!(before, logical(&store));
    clock.0.store(10, Ordering::SeqCst);
    let error = store
        .query_row(
            "WITH RECURSIVE c(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM c WHERE x<10000) SELECT sum(x) FROM c",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_err();
    match error {
        spud_store::rusqlite::Error::SqliteFailure(code, _) => {
            assert_eq!(code.extended_code.get(), spud_store::rusqlite::ffi::SQLITE_INTERRUPT)
        }
        other => panic!("unexpected SQL result: {other:?}"),
    }
    assert_eq!(
        spudd::backup_state::validate_snapshot_queue_with_budget(&mut store, &budget).unwrap_err().code(),
        "manager_snapshot_deadline",
    );
}

use spud_backup::{Budget, manager_snapshot as snapshot};
use spud_proto::types::Timestamp;
use spud_store::{Db, DbPath, OpenOptions};
use spudd::{
    backup_state::{OfflineManagerVerifier, validate_snapshot_queue},
    fixture::PinnedFixture,
    runtime::{DetectionUnavailable, InferenceUnavailable, Manager},
};
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
const NOW: i64 = 1_800_000_000;
fn now() -> Timestamp {
    Timestamp::from_secs(NOW).unwrap()
}
fn root() -> PathBuf {
    let r = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/fixtures");
    std::fs::create_dir_all(&r).unwrap();
    std::fs::set_permissions(&r, std::fs::Permissions::from_mode(0o700)).unwrap();
    tempfile::Builder::new()
        .prefix("snapshot-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(&r)
        .unwrap()
        .keep()
        .canonicalize()
        .unwrap()
}
fn setup(nonempty: bool) -> (PathBuf, PathBuf, Option<PinnedFixture>) {
    let r = root();
    let source = r.join("offline-manager-source");
    spud_store::fs::ensure_private_dir(&source).unwrap();
    let mut m = Manager::open(&source).unwrap();
    let mut fixture = None;
    if nonempty {
        let bytes=serde_json::to_vec(&serde_json::json!({"schema":"spudguard.offline-fixture.v1","collector_id":"offline-test","records":[{"timestamp":NOW,"agent":{"id":"123","name":"unverified"},"rule":{"id":"100501","level":12,"description":"Synthetic offline signal"},"data":{}}]})).unwrap();
        let path = r.join("events.json");
        spud_store::fs::write_private_file_atomic(&path, &bytes).unwrap();
        let sha = spud_proto::digest::sha256_hex(&bytes);
        let fx = PinnedFixture::load(&path, sha.as_str(), "offline-test").unwrap();
        assert_eq!(m.replay(&fx, now()).unwrap().accepted, 1);
        fixture = Some(fx);
    }
    drop(m);
    (r, source, fixture)
}
fn db(p: &Path) -> Db {
    spud_store::open_rw(&DbPath::new(p.join("offline-queue.sqlite")).unwrap(), &OpenOptions::python_shared()).unwrap()
}
fn ro(p: &Path) -> Db {
    spud_store::open_ro(&DbPath::new(p.join("offline-queue.sqlite")).unwrap(), &OpenOptions::read_only()).unwrap()
}
fn file_fact(p: &Path) -> spud_backup::FileFact {
    spud_backup::files::copy_checked(p, None, 32 * 1024 * 1024, &Budget::default(), spud_backup::files::SNAPSHOT_COPY)
        .unwrap()
}
fn logical(d: &Db) -> String {
    let mut all = String::new();
    let mut st = d.prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name").unwrap();
    let names = st.query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    for t in names {
        let mut st = d.prepare(&format!("SELECT * FROM {t} ORDER BY rowid")).unwrap();
        let n = st.column_count();
        let mut rows = st.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            all.push_str(&t);
            for i in 0..n {
                all.push_str(&format!("{:?}", row.get_ref(i).unwrap()));
            }
        }
    }
    spud_proto::digest::sha256_hex(all.as_bytes()).to_string()
}
fn roundtrip(source: &Path, r: &Path) -> PathBuf {
    let v = OfflineManagerVerifier;
    let b = Budget::default();
    let saved = r.join("snapshot");
    let old = file_fact(&source.join("offline-queue.sqlite"));
    let m = snapshot::capture(source, &saved, &v, &b).unwrap();
    assert_eq!(file_fact(&source.join("offline-queue.sqlite")), old);
    let mut wire = Vec::new();
    assert_eq!(snapshot::export(&saved, &mut wire, &v, &b).unwrap(), m);
    spud_store::fs::write_private_file_atomic(&r.join("export.bin"), &wire).unwrap();
    let received = r.join("received");
    assert_eq!(snapshot::receive(&mut wire.as_slice(), &received, &v, &b).unwrap(), m);
    let restored = r.join("offline-manager-restored");
    assert_eq!(snapshot::restore(&received, &restored, &v, &b).unwrap(), m.facts);
    assert_eq!(logical(&ro(source)), logical(&ro(&restored)));
    let paths = [source, &saved, &received, &restored];
    let inodes = paths
        .iter()
        .map(|p| {
            let m = std::fs::metadata(p.join("offline-queue.sqlite")).unwrap();
            (m.dev(), m.ino())
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(inodes.len(), 4);
    let receipt = spud_proto::canonical::to_vec_serialize(&m).unwrap();
    spud_store::fs::write_private_file_atomic(&r.join("producer-manifest-receipt.json"), &receipt).unwrap();
    restored
}
#[test]
fn snapshot_genuine_empty_and_nonempty_readonly_roundtrip_reopen_replay() {
    for nonempty in [false, true] {
        let (r, s, fx) = setup(nonempty);
        let before = file_fact(&s.join("offline-queue.sqlite"));
        let mut store = ro(&s);
        let rows = logical(&store);
        let summary = validate_snapshot_queue(&mut store).unwrap();
        assert_eq!(summary.queue_rows, u64::from(nonempty));
        assert_eq!(rows, logical(&store));
        drop(store);
        assert_eq!(file_fact(&s.join("offline-queue.sqlite")), before);
        let restored = roundtrip(&s, &r);
        let mut m = Manager::open(&restored).unwrap();
        if let Some(f) = fx {
            let ack = m.replay(&f, now()).unwrap();
            assert_eq!((ack.accepted, ack.duplicates), (0, 1));
            assert!(ack.durable);
        }
    }
}
#[test]
fn snapshot_incomplete_queue_lag_and_saturated_counters_preserved() {
    let (r, s, _) = setup(true);
    let mut m = Manager::open(&s).unwrap();
    assert_eq!(m.review(&mut InferenceUnavailable, &mut DetectionUnavailable, now(), 1).unwrap().incomplete, 1);
    drop(m);
    let mut d = db(&s);
    d.execute("DELETE FROM manager_replay_sources", []).unwrap();
    d.execute("INSERT INTO detection_failures VALUES('failed_requests',9223372036854775807)", []).unwrap();
    d.execute("INSERT INTO manager_wire_failures VALUES('failed_requests',9223372036854775807)", []).unwrap();
    let before = logical(&d);
    assert_eq!(validate_snapshot_queue(&mut d).unwrap().replay_rows, 0);
    assert_eq!(logical(&d), before);
    drop(d);
    roundtrip(&s, &r);
}
#[test]
fn snapshot_genuine_batch_retry_history_lead_attempt_and_sequence_gap() {
    let (r, s, _) = setup(true);
    let second=serde_json::to_vec(&serde_json::json!({"schema":"spudguard.offline-fixture.v1","collector_id":"offline-test","records":[{"timestamp":NOW,"agent":{"id":"123","name":"unverified"},"rule":{"id":"100502","level":12,"description":"Second synthetic signal"},"data":{}}]})).unwrap();
    let second_path = r.join("second.json");
    spud_store::fs::write_private_file_atomic(&second_path, &second).unwrap();
    let second_hash = spud_proto::digest::sha256_hex(&second);
    let fx = PinnedFixture::load(&second_path, second_hash.as_str(), "offline-test").unwrap();
    let mut m = Manager::open(&s).unwrap();
    assert_eq!(m.replay(&fx, now()).unwrap().accepted, 1);
    drop(m);
    let mut d = db(&s);
    let claim = spud_notify::outbox::claim_batch(&mut d, NOW as f64).unwrap().unwrap();
    assert_eq!(claim.members.len(), 2);
    assert_eq!(d.query_row("SELECT count(*) FROM notification_attempts", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    validate_snapshot_queue(&mut d).unwrap();
    spud_notify::outbox::finish_batch(
        &mut d,
        &claim,
        &spud_notify::outbox::PublishOutcome::Failed { code: "fixture" },
        NOW as f64 + 1.,
    )
    .unwrap();
    let later = spud_notify::outbox::claim_batch(&mut d, NOW as f64 + 61.).unwrap().unwrap();
    assert_ne!(later.batch_id, claim.batch_id);
    validate_snapshot_queue(&mut d).unwrap();
    spud_notify::outbox::finish_batch(
        &mut d,
        &later,
        &spud_notify::outbox::PublishOutcome::Accepted { message_id: None },
        NOW as f64 + 62.,
    )
    .unwrap();
    d.execute("UPDATE sqlite_sequence SET seq=seq+10 WHERE name='notification_attempts'", []).unwrap();
    validate_snapshot_queue(&mut d).unwrap();
    drop(d);
    roundtrip(&s, &r);
}
/// A batch a provider took ends in its own state; its snapshot is as good as a dry run's.
#[test]
fn snapshot_batch_a_provider_accepted_is_captured_verified_and_restored() {
    use spud_backup::manager_snapshot::ManagerVerifier;
    use spud_notify::outbox::{PROVIDER_ACCEPTED, PublishOutcome, claim_batch, finish_batch};
    let (r, s, _) = setup(true);
    let mut d = db(&s);
    let claim = claim_batch(&mut d, NOW as f64).unwrap().unwrap();
    let outcome = PublishOutcome::Accepted { message_id: Some("msg-1".into()) };
    finish_batch(&mut d, &claim, &outcome, NOW as f64 + 1.).unwrap();
    let states: (String, String) = d
        .query_row(
            "SELECT b.state,n.state FROM notification_batches b JOIN notifications n ON n.batch_id=b.id",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(states, (PROVIDER_ACCEPTED.into(), "published".into()));
    let before = logical(&d);
    assert_eq!(validate_snapshot_queue(&mut d).unwrap().queue_rows, 1);
    OfflineManagerVerifier.verify(&mut d, &Budget::default()).unwrap();
    assert_eq!(logical(&d), before);
    drop(d);
    let restored = roundtrip(&s, &r);
    let state: String = ro(&restored).query_row("SELECT state FROM notification_batches", [], |r| r.get(0)).unwrap();
    assert_eq!(state, PROVIDER_ACCEPTED);

    // It is held to all that a published batch is.
    for (sql, undo) in [
        ("UPDATE notification_batches SET published=NULL", "UPDATE notification_batches SET published=?1"),
        ("UPDATE notification_batches SET published=lease_until", "UPDATE notification_batches SET published=?1"),
        ("UPDATE notification_batches SET published=published-1", "UPDATE notification_batches SET published=?1"),
        ("UPDATE notifications SET published=published+1", "UPDATE notifications SET published=?1"),
        (
            "UPDATE notification_batches SET state='provider_refused'",
            "UPDATE notification_batches SET state='provider_accepted',published=?1",
        ),
    ] {
        let mut d = db(&s);
        d.execute(sql, []).unwrap();
        assert_eq!(validate_snapshot_queue(&mut d).unwrap_err().code(), "manager_snapshot_row", "{sql}");
        d.execute(undo, [NOW as f64 + 1.]).unwrap();
        validate_snapshot_queue(&mut d).unwrap();
    }
    // Nor may its notices say anything else.
    let mut d = db(&s);
    d.execute("UPDATE notifications SET state='failed',published=NULL,last_error='publication_failed',attempts=3", [])
        .unwrap();
    assert_eq!(validate_snapshot_queue(&mut d).unwrap_err().code(), "manager_snapshot_row");
}
#[test]
fn snapshot_simulated_detection_retains_exact_checkpoint_findings_and_duplicate_ack() {
    use spud_detect::{Config, Delivery, Id};
    use spudd::durable::{OfflineClock, SimulatedContext, SimulatedEnrollment};
    let r = root();
    let s = r.join("offline-manager-source");
    spud_store::fs::ensure_private_dir(&s).unwrap();
    let cfg = Config { rules_enabled: true, ..Config::default() };
    let mut m = Manager::open_with_detection(&s, cfg).unwrap();
    let clock = |t| OfflineClock::trusted_simulated(Id([70; 16]), t);
    let p = m
        .enroll_simulated(
            SimulatedEnrollment::trusted_local_test(Id([1; 16]), 1, Id([10; 16]), 1, Id([2; 16])),
            clock(100),
        )
        .unwrap();
    let event=serde_json::to_vec(&serde_json::json!({"schema":spud_detect::EVENT_SCHEMA,"epoch":1,"boot":Id([2;16]),"sequence":1,"event_id":Id([11;16]),"event_seconds":101,"cursor":1,"dropped":0,"target":Id([3;16]),"vantage":Id([4;16]),"severity":"critical","fact":{"kind":"account_change"}})).unwrap();
    let ctx = SimulatedContext::trusted_local_test(Delivery::Live, true);
    assert!(m.detect_simulated(p, &event, ctx, clock(101)).unwrap().durable);
    drop(m);
    let mut d = ro(&s);
    let before = logical(&d);
    validate_snapshot_queue(&mut d).unwrap();
    assert_eq!(before, logical(&d));
    drop(d);
    let restored = roundtrip(&s, &r);
    let mut m = Manager::open_with_detection(&restored, cfg).unwrap();
    let peer = m.simulated_peer(Id([1; 16]), 1).unwrap();
    assert!(m.detect_simulated(peer, &event, ctx, clock(102)).unwrap().duplicate);
}
#[test]
fn snapshot_schema_and_typed_row_corruption_refuse_readonly() {
    let mutations = [
        "CREATE TABLE unknown(x)",
        "CREATE VIEW forged AS SELECT 1",
        "CREATE TRIGGER forged AFTER INSERT ON counters BEGIN SELECT 1; END",
        "CREATE INDEX extra ON events(created)",
        "DROP INDEX queue_state",
        "DROP INDEX queue_state; CREATE INDEX queue_state ON events(state,priority,created)",
        "ALTER TABLE events ADD COLUMN extra TEXT",
        "ALTER TABLE counters RENAME TO old_counters; CREATE TABLE counters(name TEXT,value INTEGER NOT NULL)",
        "ALTER TABLE events RENAME COLUMN lease_token TO forged",
        "ALTER TABLE notifications ADD COLUMN generated TEXT GENERATED ALWAYS AS (event_id) VIRTUAL",
        "UPDATE counters SET value=-1",
        "UPDATE counters SET value=1.5",
        "INSERT INTO counters VALUES('forged',1)",
        "UPDATE events SET attempts=4",
        "UPDATE events SET state='processing'",
        "UPDATE events SET priority=26",
        "UPDATE events SET body_digest=printf('%064d',0)",
        "UPDATE events SET result='{}',state='incomplete'",
        "UPDATE events SET lease_token='invalid'",
        "UPDATE notifications SET test_event=0",
        "UPDATE manager_replay_sources SET fixture_sha256='invalid'",
        "UPDATE manager_replay_sources SET collector_id='wrong'",
        "DELETE FROM detection_origin",
        "UPDATE detection_origin SET schema='legacy'",
        "DELETE FROM detection_checkpoint",
        "UPDATE detection_checkpoint SET digest=printf('%064d',0)",
        "DELETE FROM manager_wire_origin",
        "UPDATE manager_wire_origin SET schema='legacy'",
        "INSERT INTO detection_failures VALUES('unexpected',1)",
        "INSERT INTO manager_wire_failures VALUES('failed_requests',-1)",
        "INSERT INTO detection_refusals VALUES('unknown',1,printf('%064d',0),printf('%064d',0))",
        "INSERT INTO sqlite_sequence VALUES('unknown',1)",
        "UPDATE events SET created='invalid'",
    ];
    for sql in mutations {
        let (r, s, _) = setup(true);
        let mut d = db(&s);
        d.execute_batch(sql).unwrap();
        let before = logical(&d);
        assert!(validate_snapshot_queue(&mut d).is_err(), "{sql}");
        assert_eq!(before, logical(&d), "{sql}");
        drop(d);
        let dest = r.join("refused");
        assert!(snapshot::capture(&s, &dest, &OfflineManagerVerifier, &Budget::default()).is_err(), "{sql}");
        assert!(!dest.exists());
    }
}
#[test]
fn snapshot_old_build_and_recomputed_digest_refuse_without_rewrite() {
    let (_, s, _) = setup(false);
    let mut d = db(&s);
    let bytes: Vec<u8> = d.query_row("SELECT body FROM detection_checkpoint", [], |r| r.get(0)).unwrap();
    let mut state = spud_proto::strict::parse(
        &bytes,
        &spud_proto::strict::Limits::with_max_bytes(spudd::durable::MAX_CHECKPOINT_BYTES),
    )
    .unwrap();
    state.as_object_mut().unwrap().insert("build".into(), "0".repeat(64).into());
    let bytes = spud_proto::canonical::to_vec(&state);
    let hash = spud_proto::digest::sha256_hex(&bytes);
    d.execute("UPDATE detection_checkpoint SET body=?1,digest=?2", spud_store::rusqlite::params![bytes, hash.as_str()])
        .unwrap();
    let before = logical(&d);
    assert_eq!(validate_snapshot_queue(&mut d).unwrap_err().code(), "detection_checkpoint_binding");
    assert_eq!(before, logical(&d));
}
#[test]
fn snapshot_inventory_permissions_links_and_destination_preservation() {
    for name in ["archive-segments", "archive.sqlite", "ledger.sqlite", "queue.sqlite", "other"] {
        let (r, s, _) = setup(false);
        if name == "archive-segments" {
            spud_store::fs::ensure_private_dir(&s.join(name)).unwrap();
        } else {
            spud_store::fs::write_private_file_atomic(&s.join(name), b"unsupported").unwrap();
        }
        let out = r.join("refused");
        assert_eq!(
            snapshot::capture(&s, &out, &OfflineManagerVerifier, &Budget::default()).unwrap_err().code(),
            "manager_snapshot_inventory"
        );
        assert!(!out.exists());
    }
    for mode in 0..5 {
        let (r, s, _) = setup(false);
        let marker = s.join("OFFLINE-ONLY");
        match mode {
            0 => std::fs::remove_file(&marker).unwrap(),
            1 => spud_store::fs::write_private_file_atomic(&marker, b"bad").unwrap(),
            2 => std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap(),
            3 => std::fs::hard_link(&marker, r.join("alias")).unwrap(),
            _ => {
                std::fs::remove_file(&marker).unwrap();
                std::os::unix::fs::symlink(r.join("absent"), &marker).unwrap();
            }
        }
        assert!(snapshot::capture(&s, &r.join("bad"), &OfflineManagerVerifier, &Budget::default()).is_err());
    }
    let (r, s, _) = setup(false);
    let existing = r.join("accepted");
    spud_store::fs::ensure_private_dir(&existing).unwrap();
    spud_store::fs::write_private_file_atomic(&existing.join("sentinel"), b"retained").unwrap();
    assert!(snapshot::capture(&s, &existing, &OfflineManagerVerifier, &Budget::default()).is_err());
    assert_eq!(std::fs::read(existing.join("sentinel")).unwrap(), b"retained");
}
#[test]
fn snapshot_stream_corruption_partial_deadline_and_semantic_failure_do_not_publish() {
    let (r, s, _) = setup(true);
    let v = OfflineManagerVerifier;
    let b = Budget::default();
    let saved = r.join("good");
    snapshot::capture(&s, &saved, &v, &b).unwrap();
    let mut wire = Vec::new();
    snapshot::export(&saved, &mut wire, &v, &b).unwrap();
    for (i, bytes) in
        [wire[..wire.len() - 1].to_vec(), [wire.clone(), vec![1]].concat(), vec![0; 100]].into_iter().enumerate()
    {
        let out = r.join(format!("bad-{i}"));
        assert!(snapshot::receive(&mut bytes.as_slice(), &out, &v, &b).is_err());
        assert!(!out.exists());
    }
    let mut corrupt = wire.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let out = r.join("bad-hash");
    assert!(snapshot::receive(&mut corrupt.as_slice(), &out, &v, &b).is_err());
    assert!(!out.exists());
    let expired = Budget::expired(Arc::new(spud_backup::SystemClock));
    for dest in ["expired-capture", "expired-receive", "expired-restore"] {
        let out = r.join(dest);
        let result = match dest {
            "expired-capture" => snapshot::capture(&s, &out, &v, &expired).map(|_| ()),
            "expired-receive" => snapshot::receive(&mut wire.as_slice(), &out, &v, &expired).map(|_| ()),
            _ => snapshot::restore(&saved, &out, &v, &expired).map(|_| ()),
        };
        assert!(result.is_err());
        assert!(!out.exists());
    }
    struct Refuse;
    impl snapshot::ManagerVerifier for Refuse {
        fn verify(&self, _: &mut Db, _: &Budget) -> Result<snapshot::ManagerFacts, spud_backup::BackupError> {
            Err(spud_backup::BackupError::rejected("fixture_semantic_refusal"))
        }
    }
    let out = r.join("bad-semantics");
    assert_eq!(
        snapshot::receive(&mut wire.as_slice(), &out, &Refuse, &b).unwrap_err().code(),
        "fixture_semantic_refusal"
    );
    assert!(!out.exists());
    assert!(snapshot::verify(&saved, &v, &b).is_ok());
}
#[test]
fn snapshot_strict_canonical_manifest_role_build_inventory_and_file_pins_refuse() {
    for mutation in 0..14 {
        let (r, s, _) = setup(false);
        let v = OfflineManagerVerifier;
        let b = Budget::default();
        let saved = r.join("tampered-fixture");
        snapshot::capture(&s, &saved, &v, &b).unwrap();
        let path = saved.join("manifest.json");
        let bytes = std::fs::read(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        match mutation {
            0 => value["format"] = serde_json::json!("spudguard.backup.v4"),
            1 => value["role"] = serde_json::json!("live-manager"),
            2 => value["version"] = serde_json::json!(2),
            3 => value["facts"]["build"] = serde_json::json!("0".repeat(64)),
            4 => value["facts"]["schema_sha256"] = serde_json::json!("0".repeat(64)),
            5 => value["facts"]["checkpoint_sha256"] = serde_json::json!("0".repeat(64)),
            6 => {
                value["files"].as_object_mut().unwrap().remove("OFFLINE-ONLY");
            }
            7 => value["files"]["extra.sqlite"] = value["files"]["offline-queue.sqlite"].clone(),
            8 => value["files"]["offline-queue.sqlite"]["size"] = serde_json::json!(32 * 1024 * 1024 + 1),
            9 => value["files"]["offline-queue.sqlite"]["sha256"] = serde_json::json!("0".repeat(64)),
            10 => value["unknown"] = serde_json::json!(true),
            _ => {}
        }
        let mut bytes = if mutation < 11 { spud_proto::canonical::to_vec_serialize(&value).unwrap() } else { bytes };
        if mutation == 11 {
            bytes.push(b' ');
        }
        if mutation == 12 {
            bytes.splice(1..1, b"\"format\":\"duplicate\",".iter().copied());
        }
        if mutation == 13 {
            bytes = vec![b' '; 4097];
        }
        spud_store::fs::write_private_file_atomic(&path, &bytes).unwrap();
        let mut output = Vec::new();
        assert!(snapshot::export(&saved, &mut output, &v, &b).is_err(), "mutation {mutation}");
        assert!(output.is_empty());
        let restored = r.join("offline-manager-refused");
        assert!(snapshot::restore(&saved, &restored, &v, &b).is_err());
        assert!(!restored.exists());
    }
}
#[test]
fn snapshot_attempt_sequence_batch_members_active_lease_and_temp_shadow_refuse() {
    for mutation in [
        "UPDATE sqlite_sequence SET seq=0",
        "UPDATE sqlite_sequence SET seq='bad'",
        "INSERT INTO sqlite_sequence VALUES('notification_attempts',100)",
        "UPDATE notification_attempts SET event_id='evt-bad'",
        "UPDATE notification_attempts SET attempted=attempted+1",
        "UPDATE notification_batches SET members='[]'",
        "UPDATE notification_batches SET members='[{\"attempts\":1,\"event_id\":\"bad\",\"severity\":\"high\",\"test_event\":true}]'",
        "UPDATE notifications SET lease_token=printf('%032d',0)",
        "UPDATE notifications SET batch_id='batch-bad'",
        "UPDATE notifications SET lease_until=lease_until+1",
        "CREATE TEMP TABLE events(id TEXT)",
    ] {
        let (_, s, _) = setup(true);
        let mut d = db(&s);
        spud_notify::outbox::claim_batch(&mut d, NOW as f64).unwrap().unwrap();
        validate_snapshot_queue(&mut d).unwrap();
        d.execute_batch(mutation).unwrap();
        let before = logical(&d);
        assert!(validate_snapshot_queue(&mut d).is_err(), "{mutation}");
        assert_eq!(before, logical(&d));
    }
}
#[test]
fn snapshot_cancel_during_receive_and_partial_read_keep_good_snapshot_and_no_destination() {
    use std::io::{Cursor, Read};
    use std::sync::atomic::{AtomicU64, Ordering};
    struct Clock(AtomicU64);
    impl spud_backup::Clock for Clock {
        fn monotonic(&self) -> std::time::Duration {
            std::time::Duration::from_secs(self.0.load(Ordering::SeqCst))
        }
        fn wall(&self) -> f64 {
            0.
        }
    }
    struct CancelRead {
        inner: Cursor<Vec<u8>>,
        clock: Arc<Clock>,
        left: usize,
    }
    impl Read for CancelRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.left = self.left.saturating_sub(n);
            if self.left == 0 {
                self.clock.0.store(10, Ordering::SeqCst);
            }
            Ok(n)
        }
    }
    let (r, s, _) = setup(true);
    let v = OfflineManagerVerifier;
    let b = Budget::default();
    let saved = r.join("good");
    snapshot::capture(&s, &saved, &v, &b).unwrap();
    let mut bytes = Vec::new();
    snapshot::export(&saved, &mut bytes, &v, &b).unwrap();
    let clock = Arc::new(Clock(AtomicU64::new(0)));
    let budget = Budget::until(clock.clone(), std::time::Duration::from_secs(5));
    let mut input = CancelRead { inner: Cursor::new(bytes), clock, left: 2048 };
    let dest = r.join("cancelled");
    assert!(snapshot::receive(&mut input, &dest, &v, &budget).is_err());
    assert!(!dest.exists());
    assert!(snapshot::verify(&saved, &v, &b).is_ok());
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::Other.into())
        }
    }
    let dest = r.join("broken");
    assert!(snapshot::receive(&mut Broken, &dest, &v, &b).is_err());
    assert!(!dest.exists());
}
#[test]
fn snapshot_real_queue_retry_processing_with_retained_incomplete_result_is_admitted() {
    let (r, source, _) = setup(true);
    let mut m = Manager::open(&source).unwrap();
    assert_eq!(m.review(&mut InferenceUnavailable, &mut DetectionUnavailable, now(), 1).unwrap().incomplete, 1);
    drop(m);
    let mut q = spud_core::queue::WorkQueue::open(&source.join("offline-queue.sqlite"), 1000, 3).unwrap();
    let id: String = q.db().query_row("SELECT id FROM events", [], |r| r.get(0)).unwrap();
    q.retry(&id).unwrap();
    validate_snapshot_queue(q.db_mut()).unwrap();
    let claim = q.claim(now(), 120).unwrap().unwrap();
    assert_eq!(claim.event.get("event_id").and_then(spud_proto::Value::as_str), Some(id.as_str()));
    let before = logical(q.db());
    validate_snapshot_queue(q.db_mut()).unwrap();
    assert_eq!(before, logical(q.db()));
    drop(q);
    roundtrip(&source, &r);
}
#[test]
fn snapshot_nonproducer_wal_header_refuses_before_source_sqlite_open() {
    let (r, source, _) = setup(false);
    let d = db(&source);
    d.execute_batch("PRAGMA journal_mode=WAL").unwrap();
    drop(d);
    let before = file_fact(&source.join("offline-queue.sqlite"));
    let out = r.join("wal-refused");
    assert_eq!(
        snapshot::capture(&source, &out, &OfflineManagerVerifier, &Budget::default()).unwrap_err().code(),
        "manager_snapshot_rollback_required"
    );
    assert!(!out.exists());
    assert_eq!(before, file_fact(&source.join("offline-queue.sqlite")));
    assert!(!source.join("offline-queue.sqlite-wal").exists());
    assert!(!source.join("offline-queue.sqlite-shm").exists());
}
