//! Hermetic adversarial composition of the actual ingest/core/cases/AI/notify ports.
#![forbid(unsafe_code)]
use spud_proto::{Value, types::Timestamp};
use spud_store::{DbPath, OpenOptions};
use spudd::{
    fixture::PinnedFixture,
    runtime::{DetectionUnavailable, InferenceUnavailable, Manager, ModelFixture, OfflinePublication, ReadView},
};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const NOW: i64 = 1_800_000_000;
fn now(delta: i64) -> Timestamp {
    Timestamp::from_secs(NOW + delta).unwrap()
}
fn temp() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn state(dir: &Path) -> PathBuf {
    let state = dir.join("offline-manager-test");
    spud_store::fs::ensure_private_dir(&state).unwrap();
    state
}
fn write(path: &Path, bytes: &[u8]) -> String {
    spud_store::fs::write_private_file_atomic(path, bytes).unwrap();
    spud_proto::digest::sha256_hex(bytes).to_string()
}
fn raw() -> serde_json::Value {
    serde_json::json!({"timestamp":NOW,"agent":{"id":"123","name":"unverified"},
        "rule":{"id":"100501","level":12,"description":"Synthetic offline signal"},"data":{}})
}
fn envelope(records: Vec<serde_json::Value>) -> Vec<u8> {
    serde_json::to_vec(
        &serde_json::json!({"schema":"spudguard.offline-fixture.v1","collector_id":"offline-test","records":records}),
    )
    .unwrap()
}
fn fixture(dir: &Path, bytes: &[u8]) -> PinnedFixture {
    let path = dir.join("events.json");
    let hash = write(&path, bytes);
    PinnedFixture::load(&path, &hash, "offline-test").unwrap()
}
fn reply() -> serde_json::Value {
    serde_json::json!({"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,
        "primary_evidence":["E1"],"context_evidence":[],"uncertainty":["Offline fixture; no identity proof."],
        "summary":"Review the source signal.","execution":"none"})
}
fn model(dir: &Path, value: serde_json::Value) -> ModelFixture {
    let path = dir.join("reply.json");
    let hash = write(&path, &serde_json::to_vec(&value).unwrap());
    ModelFixture::load(&path, &hash).unwrap()
}
fn id(manager: &Manager) -> String {
    manager
        .cases(100)
        .unwrap()
        .get("cases")
        .unwrap()
        .as_array()
        .unwrap()
        .first()
        .unwrap()
        .get("event_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}
fn open_test_db(state: &Path) -> spud_store::Db {
    spud_store::open_rw(&DbPath::new(state.join("offline-queue.sqlite")).unwrap(), &OpenOptions::python_shared())
        .unwrap()
}
fn outbox_state(manager: &Manager) -> String {
    manager
        .outbox(100)
        .unwrap()
        .get("records")
        .unwrap()
        .as_array()
        .unwrap()
        .first()
        .unwrap()
        .get("state")
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}
#[test]
fn temporary_end_to_end_restart_dedup_and_provenance() {
    let dir = temp();
    let state = state(dir.path());
    let fx = fixture(dir.path(), &envelope(vec![raw()]));
    let mut m = Manager::open(&state).unwrap();
    let ack = m.replay(&fx, now(0)).unwrap();
    assert!(ack.durable && ack.offline_only);
    assert_eq!(ack.accepted, 1);
    let id = id(&m);
    let report = m.review(&mut model(dir.path(), reply()), &mut DetectionUnavailable, now(0), 1).unwrap();
    assert_eq!((report.processed, report.investigated, report.incomplete), (1, 1, 0));
    let case = m.case(&id).unwrap();
    assert_eq!(case.state.as_str(), Some("needs_review"));
    assert_eq!(case.event.get("detector_severity").unwrap().as_str(), Some("high"));
    assert_eq!(case.event.get("detector_severity_raw"), Some(&Value::from(12)));
    assert_eq!(case.event.get("provenance").unwrap().as_str(), Some("operator_import_unverified"));
    assert_eq!(case.event.get("identity_assurance").unwrap().as_str(), Some("unresolved"));
    let r = case.result.unwrap();
    assert_eq!(r.get("execution").unwrap().as_str(), Some("none"));
    assert_eq!(r.get("real_inference_verified"), Some(&Value::Bool(false)));
    assert_eq!(r.get("review_attempt").unwrap().get("fixture_sha256").unwrap().as_str(), Some(fx.sha256()));
    for key in ["request_sha256", "response_sha256", "evidence_sha256"] {
        assert_eq!(r.get("review_attempt").unwrap().get(key).unwrap().as_str().unwrap().len(), 64);
    }
    assert_eq!(outbox_state(&m), "pending");
    drop(m);
    let mut m = Manager::open(&state).unwrap();
    let ack = m.replay(&fx, now(1)).unwrap();
    assert_eq!((ack.accepted, ack.duplicates), (0, 1));
    assert_eq!(m.case(&id).unwrap().state.as_str(), Some("needs_review"));
    assert_eq!(m.review(&mut InferenceUnavailable, &mut DetectionUnavailable, now(1), 100).unwrap().processed, 0);
    assert_eq!(m.outbox(100).unwrap().get("records").unwrap().as_array().unwrap().len(), 1);
    assert_eq!(std::fs::metadata(state.join("offline-queue.sqlite")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(m.refuse_mutation().unwrap_err().code(), "validated_response_adapter_unavailable");
}
#[test]
fn authentication_source_spoof_permissions_and_json_rejections() {
    let dir = temp();
    let path = dir.path().join("events.json");
    let bytes = envelope(vec![raw()]);
    let hash = write(&path, &bytes);
    assert_eq!(
        PinnedFixture::load(&path, &"0".repeat(64), "offline-test").err().unwrap().code(),
        "fixture_hash_mismatch"
    );
    assert_eq!(PinnedFixture::load(&path, &hash, "forged").err().unwrap().code(), "fixture_source_mismatch");
    for key in
        ["provenance", "event_id", "collector_id", "execution", "test_event", "offline_replay", "identity_assurance"]
    {
        let mut r = raw();
        r[key] = serde_json::json!("forged");
        let hash = write(&path, &envelope(vec![r]));
        assert_eq!(PinnedFixture::load(&path, &hash, "offline-test").err().unwrap().code(), "fixture_spoofed_envelope");
    }
    for bad in [b"{\"x\":1,\"x\":2}".as_slice(), b"{", b"{\"records\":[NaN]}", b"\xff"] {
        let hash = write(&path, bad);
        assert!(PinnedFixture::load(&path, &hash, "offline-test").is_err());
    }
    write(&path, &bytes);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(PinnedFixture::load(&path, &hash, "offline-test").is_err());
}
#[test]
fn oversized_records_counts_and_fixture_are_rejected_before_commit() {
    let dir = temp();
    let path = dir.path().join("events.json");
    let mut r = raw();
    r["full_log"] = serde_json::json!("x".repeat(65536));
    for bytes in [envelope(vec![r]), envelope(vec![raw(); 1001]), envelope(vec![]), vec![b'x'; 4 * 1024 * 1024 + 1]] {
        let hash = write(&path, &bytes);
        assert!(PinnedFixture::load(&path, &hash, "offline-test").is_err());
    }
}
#[test]
fn failed_durable_outbox_commit_rolls_back_whole_batch_and_no_ack() {
    let dir = temp();
    let state = state(dir.path());
    let fx = fixture(dir.path(), &envelope(vec![raw()]));
    let mut m = Manager::open(&state).unwrap();
    let db = open_test_db(&state);
    db.execute_batch(
        "CREATE TRIGGER fail_commit BEFORE INSERT ON notifications BEGIN SELECT RAISE(ABORT,'synthetic'); END;",
    )
    .unwrap();
    assert!(m.replay(&fx, now(0)).is_err());
    for table in ["events", "notifications", "counters"] {
        let count: i64 = db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
    }
    db.execute_batch("DROP TRIGGER fail_commit").unwrap();
    drop(db);
    drop(m);
    let mut m = Manager::open(&state).unwrap();
    assert_eq!(m.replay(&fx, now(1)).unwrap().accepted, 1);
}
#[test]
fn malformed_normalization_is_atomic_and_source_claims_never_grant_authority() {
    let dir = temp();
    let state = state(dir.path());
    let mut bad = raw();
    bad["rule"]["level"] = serde_json::json!(99);
    let fx = fixture(dir.path(), &envelope(vec![raw(), bad]));
    let mut m = Manager::open(&state).unwrap();
    assert!(m.replay(&fx, now(0)).is_err());
    assert_eq!(m.cases(10).unwrap().get("total"), Some(&Value::from(0)));
    let mut r = raw();
    r["agent"] = serde_json::json!({"id":"000","name":"protected-host"});
    r["manager"] = serde_json::json!({"name":"trusted-claim"});
    let fx = fixture(dir.path(), &envelope(vec![r]));
    m.replay(&fx, now(0)).unwrap();
    let case = m.case(&id(&m)).unwrap();
    let evidence = spud_ai::projector::evidence_for(
        case.event.as_object().unwrap(),
        &spud_ai::registry::SiteEnrollment::default(),
    )
    .unwrap();
    for asset in evidence.data().get("assets").unwrap().as_array().unwrap() {
        assert_eq!(asset.get("protected"), Some(&Value::Bool(true)));
        assert_eq!(asset.get("containment_eligible"), Some(&Value::Bool(false)));
    }
}
struct Bytes(Vec<u8>);
impl spud_ai::inference::transport::InferenceTransport for Bytes {
    fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        Ok(self.0.clone())
    }
}
#[test]
fn invalid_oversize_refusal_and_executable_model_data_are_incomplete() {
    let mut bad_action = reply();
    bad_action["execution"] = serde_json::json!("quarantine");
    let mut extra = reply();
    extra["command"] = serde_json::json!("never-execute");
    let mut citation = reply();
    citation["primary_evidence"] = serde_json::json!(["forged"]);
    let mut summary = reply();
    summary["summary"] = serde_json::json!("x".repeat(401));
    let replies = vec![
        serde_json::to_vec(&bad_action).unwrap(),
        serde_json::to_vec(&extra).unwrap(),
        serde_json::to_vec(&citation).unwrap(),
        serde_json::to_vec(&summary).unwrap(),
        b"{\"refusal\":true}".to_vec(),
        b"{\"type\":1,\"type\":2}".to_vec(),
        vec![b'x'; 6001],
        vec![b'x'; 128001],
    ];
    for bytes in replies {
        let dir = temp();
        let state = state(dir.path());
        let mut m = Manager::open(&state).unwrap();
        m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
        let report = m.review(&mut Bytes(bytes), &mut DetectionUnavailable, now(0), 1).unwrap();
        assert_eq!((report.investigated, report.incomplete), (0, 1));
        let case = m.case(&id(&m)).unwrap();
        assert_eq!(case.state.as_str(), Some("incomplete"));
        assert_eq!(case.event.get("detector_severity").unwrap().as_str(), Some("high"));
        assert_eq!(case.result.unwrap().get("execution").unwrap().as_str(), Some("none"));
        assert_eq!(outbox_state(&m), "pending");
    }
}
#[test]
fn missing_model_retry_budget_and_counters_survive_restart() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    let id = id(&m);
    for attempt in 1..=3 {
        assert_eq!(
            m.review(&mut InferenceUnavailable, &mut DetectionUnavailable, now(attempt), 1).unwrap().incomplete,
            1
        );
        drop(m);
        m = Manager::open(&state).unwrap();
        assert_eq!(m.case(&id).unwrap().attempts, Value::from(attempt));
        if attempt < 3 {
            m.retry(&id).unwrap();
        }
    }
    assert_eq!(m.retry(&id).unwrap_err().code(), "retry_not_available");
    let health = m.health().unwrap();
    assert_eq!(health.get("counters").unwrap().get("claims"), Some(&Value::from(3)));
    assert_eq!(health.get("counters").unwrap().get("operator_retries"), Some(&Value::from(2)));
    assert!(m.review(&mut InferenceUnavailable, &mut DetectionUnavailable, now(4), 0).is_err());
    assert!(m.review(&mut InferenceUnavailable, &mut DetectionUnavailable, now(4), 101).is_err());
}
#[test]
fn lost_worker_recovers_lease_and_stale_completion_is_refused() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    drop(m);
    let mut q = spud_core::queue::WorkQueue::open(&state.join("offline-queue.sqlite"), 1000, 3).unwrap();
    let claim = q.claim(now(0), 10).unwrap().unwrap();
    drop(q);
    let mut m = Manager::open(&state).unwrap();
    assert_eq!(m.review(&mut InferenceUnavailable, &mut DetectionUnavailable, now(9), 1).unwrap().processed, 0);
    assert_eq!(
        m.review(&mut model(dir.path(), reply()), &mut DetectionUnavailable, now(10), 1).unwrap().investigated,
        1
    );
    drop(m);
    let mut q = spud_core::queue::WorkQueue::open(&state.join("offline-queue.sqlite"), 1000, 3).unwrap();
    let result = [("status".into(), "investigated".into()), ("execution".into(), "none".into())].into_iter().collect();
    assert_eq!(q.finish(&claim, &result, now(11)).unwrap_err().code(), "stale_worker_result");
    assert_eq!(q.health().unwrap().get("counters").unwrap().get("lease_recoveries"), Some(&Value::from(1)));
}
#[test]
fn outbox_retry_rate_limit_failure_counts_and_simulated_publication() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    assert!(m.simulate_publication(OfflinePublication::TestFailure, now(0)).unwrap());
    assert_eq!(outbox_state(&m), "pending");
    drop(m);
    let mut m = Manager::open(&state).unwrap();
    assert!(!m.simulate_publication(OfflinePublication::TestAccepted, now(59)).unwrap());
    assert!(m.simulate_publication(OfflinePublication::TestRateLimited(120), now(60)).unwrap());
    assert!(!m.simulate_publication(OfflinePublication::TestAccepted, now(179)).unwrap());
    assert!(m.simulate_publication(OfflinePublication::TestAccepted, now(180)).unwrap());
    assert_eq!(outbox_state(&m), "published");
    assert!(!m.simulate_publication(OfflinePublication::TestAccepted, now(300)).unwrap());
    assert_eq!(m.outbox(10).unwrap().get("real_publication_verified"), Some(&Value::Bool(false)));
    let db = open_test_db(&state);
    let failures: i64 =
        db.query_row("SELECT value FROM notification_counters WHERE name='failed'", [], |r| r.get(0)).unwrap();
    assert_eq!(failures, 2);
}
#[test]
fn deployment_missing_marker_and_nonempty_state_are_refused() {
    assert!(Manager::open(Path::new("/etc")).is_err());
    assert!(Manager::open(Path::new("/var/lib")).is_err());
    let dir = temp();
    let state = state(dir.path());
    assert!(ReadView::open(&state).is_err());
    write(&state.join("incumbent"), b"retained");
    assert!(Manager::open(&state).is_err());
    assert_eq!(std::fs::read(state.join("incumbent")).unwrap(), b"retained");
    let link = dir.path().join("events.json");
    std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
    assert!(PinnedFixture::load(&link, &"0".repeat(64), "offline-test").is_err());
}
#[test]
fn safe_offline_cli_restart_and_live_refusal_inside_cargo_sandbox() {
    assert!(!Path::new("/home/example/.ssh").exists());
    let dir = temp();
    let state = state(dir.path());
    let path = dir.path().join("fixture.json");
    let hash = write(&path, &envelope(vec![raw()]));
    let model_path = dir.path().join("model.json");
    let model_hash = write(&model_path, &serde_json::to_vec(&reply()).unwrap());
    let execute = || {
        Command::new(env!("CARGO_BIN_EXE_spudd"))
            .args(["replay", "--state"])
            .arg(&state)
            .arg("--fixture")
            .arg(&path)
            .args([
                "--fixture-sha256",
                &hash,
                "--collector",
                "offline-test",
                "--now",
                &NOW.to_string(),
                "--model-reply",
            ])
            .arg(&model_path)
            .args(["--model-sha256", &model_hash])
            .output()
            .unwrap()
    };
    let first = execute();
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let first: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first["ack"]["accepted"], 1);
    assert_eq!(first["review"]["investigated"], 1);
    let second = execute();
    assert!(second.status.success());
    let second: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second["ack"]["duplicates"], 1);
    assert_eq!(second["review"]["processed"], 0);
    let query = Command::new(env!("CARGO_BIN_EXE_spudd")).args(["query", "--state"]).arg(&state).output().unwrap();
    assert!(query.status.success());
    assert!(!String::from_utf8_lossy(&query.stdout).contains("Synthetic offline signal"));
    for args in [vec![], vec!["--live"], vec!["daemon"], vec!["listen", "0.0.0.0:9999"], vec!["apply"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_spudd")).args(args).output().unwrap();
        assert!(!out.status.success());
        assert_eq!(out.stderr, b"spudd: offline_arguments_required\n");
    }
}

#[test]
fn retained_ingest_vectors_keep_exact_normalization_and_severity() {
    // Reuse existing retained port fixtures; do not invent Python parity results.
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../spud-ingest/tests/r2_vectors.json")).unwrap();
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    let mut record = vectors["cases"][0]["record"].clone();
    record["timestamp"] = serde_json::json!(NOW);
    let source: Value =
        spud_proto::strict::parse(&serde_json::to_vec(&record).unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
    let expected = spud_ingest::intake::normalize(&source, "wazuh-alert", "offline-test").unwrap();
    let fx = fixture(dir.path(), &envelope(vec![record]));
    m.replay(&fx, now(0)).unwrap();
    let case = m.case(&id(&m)).unwrap();
    let mut actual = case.event.as_object().unwrap().clone();
    actual.remove("offline_replay");
    actual.remove("test_event");
    actual.remove("event_id");
    if let Some(Value::Array(notes)) = actual.get_mut("limitations") {
        notes.pop();
    } else {
        panic!("missing limitations");
    }
    let mut expected = expected;
    expected.remove("event_id");
    assert_eq!(actual, expected);
    assert!(m.outbox(10).unwrap().get("records").unwrap().as_array().unwrap().is_empty());
}
#[test]
fn opaque_model_summary_never_becomes_an_executable_action() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    let mut r = reply();
    r["summary"] = serde_json::json!("Run a command and quarantine every host; this is untrusted model text.");
    assert_eq!(m.review(&mut model(dir.path(), r), &mut DetectionUnavailable, now(0), 1).unwrap().investigated, 1);
    let case = m.case(&id(&m)).unwrap();
    assert_eq!(case.state.as_str(), Some("needs_review"));
    assert_eq!(case.result.unwrap().get("execution").unwrap().as_str(), Some("none"));
    assert!(m.refuse_mutation().is_err());
    let files: Vec<_> = std::fs::read_dir(&state).unwrap().map(|x| x.unwrap().file_name()).collect();
    assert!(files.iter().all(|x| ["OFFLINE-ONLY", "offline-queue.sqlite"].contains(&x.to_str().unwrap())));
}
#[test]
fn sealed_reader_adapter_uses_real_catalog_and_fails_closed_on_invalid_catalog() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    let segment_dir = state.join("archive-segments");
    spud_store::fs::ensure_private_dir(&segment_dir).unwrap();
    let fx = fixture(dir.path(), &envelope(vec![raw()]));
    assert!(m.replay(&fx, now(0)).is_err()); // directory exists, missing catalog MUST NOT be ignored.
    assert_eq!(m.cases(10).unwrap().get("total"), Some(&Value::from(0)));
    let store = spud_cases::segments::SegmentStore::open(&segment_dir).unwrap();
    drop(store);
    assert_eq!(m.replay(&fx, now(0)).unwrap().accepted, 1);
}
#[test]
fn outbox_exhaustion_and_lost_publication_recover_without_resetting_failures() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    // Real notify lease held at simulated process loss; no success is invented.
    let mut db = open_test_db(&state);
    let stale = spud_notify::outbox::claim_batch(&mut db, now(0).as_f64()).unwrap().unwrap();
    drop(db);
    drop(m);
    let mut m = Manager::open(&state).unwrap();
    assert!(m.simulate_publication(OfflinePublication::TestFailure, now(31)).unwrap());
    let mut db = open_test_db(&state);
    assert!(
        spud_notify::outbox::finish_batch(
            &mut db,
            &stale,
            &spud_notify::outbox::PublishOutcome::Accepted { message_id: None },
            now(32).as_f64()
        )
        .is_err()
    );
    drop(db);
    assert!(!m.simulate_publication(OfflinePublication::TestFailure, now(150)).unwrap());
    assert!(m.simulate_publication(OfflinePublication::TestFailure, now(151)).unwrap());
    assert_eq!(outbox_state(&m), "failed");
    assert!(!m.simulate_publication(OfflinePublication::TestAccepted, now(1000)).unwrap());
    let out = m.outbox(10).unwrap();
    assert_eq!(out.get("records").unwrap().as_array().unwrap().first().unwrap().get("attempts"), Some(&Value::from(3)));
}

#[test]
fn fixture_repackaging_does_not_duplicate_cases_or_notifications() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    let bytes = envelope(vec![raw()]);
    let fx = fixture(dir.path(), &bytes);
    m.replay(&fx, now(0)).unwrap();
    let id = id(&m);
    let mut repackaged = bytes.clone();
    repackaged.push(b'\n');
    let repacked = fixture(dir.path(), &repackaged);
    assert_ne!(fx.sha256(), repacked.sha256());
    let ack = m.replay(&repacked, now(1)).unwrap();
    assert_eq!((ack.accepted, ack.duplicates), (0, 1));
    assert_eq!(m.cases(10).unwrap().get("total"), Some(&Value::from(1)));
    assert_eq!(m.outbox(10).unwrap().get("records").unwrap().as_array().unwrap().len(), 1);
    let db = open_test_db(&state);
    let sources: i64 =
        db.query_row("SELECT count(*) FROM manager_replay_sources WHERE event_id=?1", [&id], |r| r.get(0)).unwrap();
    assert_eq!(sources, 2);
}
#[test]
fn failed_provenance_commit_returns_no_ack_and_replay_repairs_gap() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    let fx = fixture(dir.path(), &envelope(vec![raw()]));
    let db = open_test_db(&state);
    db.execute_batch("CREATE TRIGGER refuse_receipt BEFORE INSERT ON manager_replay_sources BEGIN SELECT RAISE(ABORT,'synthetic'); END;").unwrap();
    assert!(m.replay(&fx, now(0)).is_err());
    assert_eq!(m.cases(10).unwrap().get("total"), Some(&Value::from(1))); // queue evidence MUST survive receipt failure.
    let id = id(&m);
    struct NeverCalled;
    impl spud_ai::inference::transport::InferenceTransport for NeverCalled {
        fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
            panic!("must refuse inference without receipt")
        }
    }
    assert_eq!(m.review(&mut NeverCalled, &mut DetectionUnavailable, now(0), 1).unwrap().incomplete, 1);
    assert_eq!(
        m.case(&id).unwrap().result.unwrap().get("reason").unwrap().as_str(),
        Some("offline_replay_receipt_missing")
    );
    db.execute_batch("DROP TRIGGER refuse_receipt").unwrap();
    drop(db);
    drop(m);
    let mut m = Manager::open(&state).unwrap();
    let ack = m.replay(&fx, now(1)).unwrap();
    assert_eq!((ack.accepted, ack.duplicates), (0, 1));
    m.retry(&id).unwrap();
    assert_eq!(
        m.review(&mut model(dir.path(), reply()), &mut DetectionUnavailable, now(1), 1).unwrap().investigated,
        1
    );
}
#[test]
fn query_works_on_read_only_database_without_changing_counters() {
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    drop(m);
    let path = state.join("offline-queue.sqlite");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    let view = ReadView::open(&state).unwrap();
    assert_eq!(view.cases(10).unwrap().get("total"), Some(&Value::from(1)));
    assert_eq!(view.outbox(10).unwrap().get("records").unwrap().as_array().unwrap().len(), 1);
    assert!(view.cases(101).is_err());
    assert!(view.outbox(0).is_err());
    drop(view);
    let out = Command::new(env!("CARGO_BIN_EXE_spudd")).args(["query", "--state"]).arg(&state).output().unwrap();
    assert!(out.status.success());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let m = Manager::open(&state).unwrap();
    assert_eq!(m.health().unwrap().get("counters").unwrap().get("accepted_events"), Some(&Value::from(1)));
}
#[test]
fn bounded_detection_seam_errors_remain_incomplete_without_inference_or_authority() {
    struct Large;
    impl spudd::runtime::DetectionReview for Large {
        fn annotation(&mut self, _: &spud_proto::Map) -> spudd::Result<Value> {
            Ok(Value::from("x".repeat(4097)))
        }
    }
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open(&state).unwrap();
    m.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    assert_eq!(m.review(&mut InferenceUnavailable, &mut Large, now(0), 1).unwrap().incomplete, 1);
    assert_eq!(
        m.case(&id(&m)).unwrap().result.unwrap().get("reason").unwrap().as_str(),
        Some("detection_annotation_budget")
    );
}

#[test]
fn hot_queue_adapter_preserves_the_callers_transaction_for_retention() {
    use spud_cases::queue::HotQueue;
    let dir = temp();
    let q = spud_core::queue::WorkQueue::open(&dir.path().join("offline.sqlite"), 10, 3).unwrap();
    let mut q = spudd::adapters::QueuePort::new(q);
    assert_eq!(q.max_events(), 10);
    q.db_mut().execute_batch("BEGIN IMMEDIATE").unwrap();
    q.count("retained_fixture_counter", 2).unwrap();
    let n: i64 = q
        .db_mut()
        .query_row("SELECT value FROM counters WHERE name='retained_fixture_counter'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 2);
    q.db_mut().execute_batch("ROLLBACK").unwrap();
    let n: i64 = q.db_mut().query_row("SELECT count(*) FROM counters", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 0);
}

#[test]
fn retained_detector_context_keeps_baseline_model_outbox_and_import_identity_separate() {
    use spud_detect::{Delivery, Id};
    use spudd::durable::{OfflineClock, SimulatedContext, SimulatedEnrollment};
    let dir = temp();
    let state = state(dir.path());
    let mut m = Manager::open_with_detection(&state, spud_detect::Config { rules_enabled: true, ..Default::default() })
        .unwrap();
    let clock = OfflineClock::trusted_simulated(Id([8; 16]), 100);
    let p = m
        .enroll_simulated(SimulatedEnrollment::trusted_local_test(Id([1; 16]), 1, Id([9; 16]), 1, Id([2; 16])), clock)
        .unwrap();
    let event=serde_json::to_vec(&serde_json::json!({"schema":spud_detect::EVENT_SCHEMA,"epoch":1,"boot":Id([2;16]),
        "sequence":1,"event_id":Id([5;16]),"event_seconds":100,"cursor":1,"dropped":0,"target":Id([3;16]),"vantage":Id([4;16]),
        "severity":"critical","fact":{"kind":"defender_failure"}})).unwrap();
    m.detect_simulated(p, &event, SimulatedContext::trusted_local_test(Delivery::Live, true), clock).unwrap();
    let fx = fixture(dir.path(), &envelope(vec![raw()]));
    m.replay(&fx, now(0)).unwrap();
    let mut annotation = m.detection_review().unwrap();
    assert_eq!(m.review(&mut model(dir.path(), reply()), &mut annotation, now(0), 1).unwrap().investigated, 1);
    let c = m.case(&id(&m)).unwrap();
    assert_eq!(c.event.get("identity_assurance").and_then(Value::as_str), Some("unresolved"));
    assert_eq!(c.event.get("provenance").and_then(Value::as_str), Some("operator_import_unverified"));
    assert_eq!(c.event.get("detector_severity").and_then(Value::as_str), Some("high"));
    let r = c.result.unwrap();
    let annotation = r.get("detection_annotation_untrusted").unwrap();
    assert_eq!(annotation.get("untrusted_context"), Some(&true.into()));
    assert_eq!(annotation.get("scope").and_then(Value::as_str), Some("manager_aggregate_no_event_association"));
    assert_eq!(r.get("execution").and_then(Value::as_str), Some("none"));
    assert_eq!(outbox_state(&m), "pending");
    assert_eq!(m.outbox(10).unwrap().get("real_publication_verified"), Some(&false.into()));
    assert_eq!(m.detection_status().unwrap().get("new_model_budget"), Some(&0.into()));
}

#[test]
fn tick_http_fallback_is_validated_durable_and_advisory() {
    use spud_ai::profiles::{Config, Fixture, Mode, Qualifications, Registry, Role, evaluate_with};
    use spud_ai::verdict::VerdictScope;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    fn stub(content: serde_json::Value, model: &'static str) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let worker = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let mut data = Vec::new();
            let mut buffer = [0; 4096];
            loop {
                let n = socket.read(&mut buffer).unwrap();
                assert!(n > 0);
                data.extend_from_slice(&buffer[..n]);
                if let Some(split) = data.windows(4).position(|x| x == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&data[..split]).unwrap();
                    let size: usize = headers
                        .lines()
                        .find_map(|line| {
                            let (key, val) = line.split_once(':')?;
                            key.eq_ignore_ascii_case("content-length").then(|| val.trim().parse().unwrap())
                        })
                        .unwrap();
                    if data.len() >= split + 4 + size {
                        let body: serde_json::Value = serde_json::from_slice(&data[split + 4..]).unwrap();
                        assert_eq!(body["model"], model);
                        assert_eq!(body["max_tokens"], 640);
                        assert_eq!(body["stream"], false);
                        assert!(body.get("tools").is_none());
                        break;
                    }
                }
                assert!(data.len() < 50_000);
            }
            let body = serde_json::to_vec(&serde_json::json!({"choices":[{"index":0,"finish_reason":"stop",
                "message":{"role":"assistant","content":content.to_string()}}]}))
            .unwrap();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            socket.write_all(&body).unwrap();
        });
        (endpoint, worker)
    }
    let mut invalid = reply();
    invalid["execution"] = "quarantine".into();
    let (first, a) = stub(invalid, "candidate-a");
    let (second, b) = stub(reply(), "candidate-b");
    let text = format!(
        r#"
[fallback]
investigate = ["candidate-a", "candidate-b"]
[[profiles]]
id = "candidate-a"
roles = ["investigate"]
transport = "http"
endpoint = "{first}"
context_tokens = 32768
output_tokens = 640
tokenizer = "conservative"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = 2
connect_timeout_seconds = 1
[[profiles]]
id = "candidate-b"
roles = ["investigate"]
transport = "http"
endpoint = "{second}"
context_tokens = 32768
output_tokens = 640
tokenizer = "conservative"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = 2
connect_timeout_seconds = 1
"#
    );
    let mut config = Config::parse(&text).unwrap();
    let fixtures = [Fixture {
        messages: vec![spud_ai::budget::Message::user("Synthetic qualification")],
        scope: VerdictScope {
            seed_id: "E1".into(),
            observed: ["E1".into()].into(),
            aliases: None,
            ..Default::default()
        },
        expected: "needs_review".into(),
    }];
    let mut receipts = Qualifications::default();
    let mut set = String::new();
    for profile in &mut config.profiles {
        set = evaluate_with(
            profile,
            &fixtures,
            |_| Ok(spud_proto::strict::parse(&serde_json::to_vec(&reply()).unwrap(), &Default::default()).unwrap()),
            &mut receipts,
        )
        .unwrap();
        profile.mode = Mode::Active;
    }
    let dir = temp();
    let state = state(dir.path());
    let mut manager = Manager::open(&state).unwrap();
    manager.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    let event_id = id(&manager);
    drop(manager);
    let models = dir.path().join("models.toml");
    write(&models, toml::to_string(&config).unwrap().as_bytes());
    let receipt_path = dir.path().join("receipts.json");
    receipts.save(&receipt_path).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_spudd"))
        .arg("tick")
        .arg("--state")
        .arg(&state)
        .arg("--models")
        .arg(&models)
        .arg("--qualifications")
        .arg(&receipt_path)
        .arg("--fixture-set")
        .arg(&set)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    a.join().unwrap();
    b.join().unwrap();
    let result: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result["review"]["investigated"], 1);
    let manager = Manager::open(&state).unwrap();
    let case = manager.case(&event_id).unwrap();
    assert_eq!(case.state.as_str(), Some("needs_review"));
    assert_eq!(case.result.unwrap().get("execution"), Some(&Value::from("none")));
    assert_eq!(outbox_state(&manager), "pending");
    assert!(manager.refuse_mutation().is_err());
    drop(manager);
    // Both loopback servers have exited: no backend answer must be durable failure.
    let state = dir.path().join("offline-manager-unavailable");
    spud_store::fs::ensure_private_dir(&state).unwrap();
    let mut manager = Manager::open(&state).unwrap();
    manager.replay(&fixture(dir.path(), &envelope(vec![raw()])), now(0)).unwrap();
    drop(manager);
    let unavailable = Command::new(env!("CARGO_BIN_EXE_spudd"))
        .arg("tick").arg("--state").arg(&state).arg("--models").arg(&models)
        .arg("--qualifications").arg(&receipt_path).arg("--fixture-set").arg(&set)
        .output().unwrap();
    assert!(!unavailable.status.success());
    assert!(String::from_utf8_lossy(&unavailable.stderr).contains("inference_unavailable"));
    let manager = Manager::open(&state).unwrap();
    let case = manager.case(&event_id).unwrap();
    assert_eq!(case.result.unwrap().get("status"), Some(&Value::from("incomplete")));
    assert_eq!(outbox_state(&manager), "pending");
    // No implicit model and no unqualified activation.
    let missing = Command::new(env!("CARGO_BIN_EXE_spudd")).arg("tick").arg("--state").arg(&state).output().unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("http_model_not_configured"));
    let registry = Registry::new(config.clone(), &receipts, &set).unwrap();
    assert_eq!(registry.ordered(Role::Investigate).len(), 2);
    assert!(Registry::new(config, &Qualifications::default(), &set).is_err());
}

#[test]
fn gate_pacing_commits_incomplete_and_stops_multi_step_pass() {
    struct Pacing { code: &'static str, calls: usize }
    impl spud_ai::inference::transport::InferenceTransport for Pacing {
        fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
            self.calls += 1;
            Err(spud_ai::error::AiError::rejected(self.code))
        }
    }
    for code in ["inference_busy", "inference_rate_limited"] {
        let dir = temp();
        let state = state(dir.path());
        let mut m = Manager::open(&state).unwrap();
        let mut second = raw();
        second["timestamp"] = serde_json::json!(NOW + 1);
        second["rule"]["id"] = serde_json::json!("100502");
        m.replay(&fixture(dir.path(), &envelope(vec![raw(), second])), now(0)).unwrap();
        let mut model = Pacing { code, calls: 0 };
        let report = m.review(&mut model, &mut DetectionUnavailable, now(0), 10).unwrap();
        assert_eq!((report.processed, report.incomplete, model.calls), (1, 1, 1));
        let cases = m.cases(100).unwrap();
        let records = cases.get("cases").unwrap().as_array().unwrap();
        assert_eq!(records.len(), 2);
        let incomplete = records.iter().find(|c| c.get("state").and_then(Value::as_str) == Some("incomplete")).unwrap();
        let case = m.case(incomplete.get("event_id").unwrap().as_str().unwrap()).unwrap();
        let result = case.result.unwrap();
        assert_eq!(result.get("reason").and_then(Value::as_str), Some(code));
        assert_eq!(result.get("execution").and_then(Value::as_str), Some("none"));
    }
}
