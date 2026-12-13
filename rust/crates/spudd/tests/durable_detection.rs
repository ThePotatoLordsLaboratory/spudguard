//! Synthetic authenticated boundary only. These capabilities are constructed by
//! trusted local test code; fixtures never authenticate an actual endpoint.
#![forbid(unsafe_code)]
use spud_detect::{Config, Delivery, Health, Id, MAX_GAPS};
use spud_store::{Db, DbPath, OpenOptions};
use spudd::{
    durable::{
        MAX_CHECKPOINT_BYTES, MAX_DURABLE_EVIDENCE, OfflineClock, OfflinePeer, SimulatedContext, SimulatedEnrollment,
    },
    runtime::Manager,
};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
fn id(x: u8) -> Id {
    Id([x; 16])
}
fn clock(t: u64) -> OfflineClock {
    OfflineClock::trusted_simulated(id(70), t)
}
fn context() -> SimulatedContext {
    SimulatedContext::trusted_local_test(Delivery::Live, true)
}
fn config() -> Config {
    Config { rules_enabled: true, ..Config::default() }
}
fn setup() -> (tempfile::TempDir, PathBuf, Manager, OfflinePeer) {
    setup_config(config())
}
fn setup_config(cfg: Config) -> (tempfile::TempDir, PathBuf, Manager, OfflinePeer) {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("offline-manager-detection");
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut m = Manager::open_with_detection(&path, cfg).unwrap();
    let peer =
        m.enroll_simulated(SimulatedEnrollment::trusted_local_test(id(1), 1, id(10), 1, id(2)), clock(100)).unwrap();
    (dir, path, m, peer)
}
fn db(path: &Path) -> Db {
    spud_store::open_rw(&DbPath::new(path.join("offline-queue.sqlite")).unwrap(), &OpenOptions::python_shared())
        .unwrap()
}
fn event(sequence: u64) -> Vec<u8> {
    event_epoch(sequence, 1, id(2))
}
fn event_epoch(sequence: u64, epoch: u64, boot: Id) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"schema":spud_detect::EVENT_SCHEMA,"epoch":epoch,"boot":boot,
        "sequence":sequence,"event_id":Id(sequence.to_le_bytes().repeat(2).try_into().unwrap()),"event_seconds":100+sequence,
        "cursor":sequence,"dropped":0,"target":id(3),"vantage":id(4),"severity":"critical","fact":{"kind":"account_change"}})).unwrap()
}
fn n(m: &Manager, key: &str) -> u64 {
    m.detection_status().unwrap().get(key).unwrap().as_u64().unwrap()
}
fn counter(m: &Manager, key: &str) -> u64 {
    m.detection_status().unwrap().get("counters").unwrap().get(key).unwrap().as_u64().unwrap()
}
fn digest(bytes: &[u8]) -> String {
    spud_proto::digest::sha256_hex(bytes).as_str().to_owned()
}

#[test]
fn synthetic_boundary_evidence_finding_query_restart_and_lost_ack_are_durable() {
    let (_dir, path, mut m, p) = setup();
    let a = m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    assert!(a.durable && a.offline_only && a.sequence_accepted && !a.duplicate);
    assert_eq!(a.provenance, "trusted_simulated_local_offline");
    assert_eq!((n(&m, "evidence"), n(&m, "findings"), counter(&m, "findings")), (1, 1, 1));
    let findings = m.detection_findings(10).unwrap();
    let f = &findings.as_array().unwrap()[0];
    assert_eq!(f.get("severity").unwrap().as_str(), Some("critical"));
    assert_eq!(f.get("enforcement"), Some(&false.into()));
    assert_eq!(m.detection_source(p).unwrap().health, Health::Alive);
    drop(m);
    for _ in 0..4 {
        m = Manager::open_with_detection(&path, config()).unwrap();
        let p = m.simulated_peer(id(1), 1).unwrap();
        assert_eq!(m.detection_source(p).unwrap().health, Health::Unknown);
        assert!(m.detect_simulated(p, &event(1), context(), clock(999999)).unwrap().duplicate);
        assert_eq!(counter(&m, "findings"), 1);
        assert_eq!(m.detection_source(p).unwrap().health, Health::Unknown);
        drop(m);
    }
    let m = Manager::open_with_detection(&path, config()).unwrap();
    assert_eq!(m.detection_findings(10).unwrap(), findings);
    let store = db(&path);
    let provenance: Vec<u8> = store.query_row("SELECT body FROM detection_evidence", [], |r| r.get(0)).unwrap();
    assert!(String::from_utf8(provenance).unwrap().contains("trusted_simulated_local_offline"));
    let baseline: i64 = store.query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
    let outbox: i64 = store.query_row("SELECT count(*) FROM notifications", [], |r| r.get(0)).unwrap();
    assert_eq!((baseline, outbox), (0, 0));
}
#[test]
fn spoofed_imports_json_proof_and_unknown_peer_cannot_enroll() {
    let (_dir, path, mut m, p) = setup();
    assert_eq!(m.refuse_detector_import(&event(1)).unwrap_err().code(), "operator_import_unverified");
    for key in ["device", "enrollment", "native_context_verified", "delivery", "peer", "approval", "role"] {
        let mut fake: serde_json::Value = serde_json::from_slice(&event(1)).unwrap();
        fake[key] = serde_json::json!(true);
        assert!(m.detect_simulated(p, &serde_json::to_vec(&fake).unwrap(), context(), clock(101)).is_err());
    }
    let (_other, _path, mut other, other_peer) = setup();
    let alien = other
        .enroll_simulated(SimulatedEnrollment::trusted_local_test(id(9), 1, id(19), 1, id(2)), clock(101))
        .unwrap();
    assert!(m.detect_simulated(alien, &event(1), context(), clock(102)).is_err());
    assert!(other.detect_simulated(other_peer, &event(1), context(), clock(102)).is_ok());
    assert_eq!(n(&m, "evidence"), 0);
    assert_eq!(n(&m, "refusals"), 9);
    drop(m);
    let m = Manager::open_with_detection(&path, config()).unwrap();
    assert_eq!(n(&m, "refusals"), 9);
    assert_eq!(n(&m, "failed_requests"), 8);
}
#[test]
fn native_decoder_claim_stays_unverified_without_explicit_simulated_capability() {
    let (_dir, _path, mut m, p) = setup();
    m.detect_simulated(p, &event(1), SimulatedContext::trusted_local_test(Delivery::Live, false), clock(101)).unwrap();
    assert_eq!(n(&m, "evidence"), 1);
    assert_eq!(n(&m, "findings"), 0);
}
#[test]
fn boot_changes_regression_and_unknown_clock_freeze_and_never_freshen_spool() {
    for bad in [OfflineClock::uncertain(), OfflineClock::trusted_simulated(id(71), 0), clock(50)] {
        let (_dir, path, mut m, p) = setup();
        m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
        m.detect_simulated(p, &event(2), context(), bad).unwrap();
        assert_eq!(m.detection_source(p).unwrap().health, Health::Unknown);
        drop(m);
        m = Manager::open_with_detection(&path, config()).unwrap();
        m.detect_simulated(p, &event(3), context(), clock(10000000)).unwrap();
        let s = m.detection_source(p).unwrap();
        assert_eq!(s.health, Health::Unknown);
        assert_eq!(s.counters.late, 2);
        assert_eq!(m.detection_status().unwrap().get("clock_uncertain"), Some(&true.into()));
        assert_eq!((n(&m, "new_model_budget"), n(&m, "new_page_budget")), (0, 0));
    }
}
#[test]
fn restarts_spooled_and_replay_cannot_refresh_liveness_but_new_live_proof_can() {
    let (_dir, path, mut m, p) = setup();
    m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    drop(m);
    m = Manager::open_with_detection(&path, config()).unwrap();
    m.detect_simulated(p, &event(2), SimulatedContext::trusted_local_test(Delivery::Spooled, true), clock(102))
        .unwrap();
    assert_eq!(m.detection_source(p).unwrap().health, Health::Unknown);
    m.detect_simulated(p, &event(3), context(), clock(103)).unwrap();
    assert_eq!(m.detection_source(p).unwrap().health, Health::Alive);
}
#[test]
fn epochs_gap_archives_exhaustion_and_reorder_are_retained_across_restart() {
    let (_dir, path, mut m, p) = setup();
    m.detect_simulated(p, &event(3), context(), clock(101)).unwrap();
    m.detect_simulated(p, &event(1), context(), clock(102)).unwrap();
    let before = m.detection_source(p).unwrap();
    assert_eq!(before.gap_count, 1);
    assert_eq!(before.gaps[0].first, 2);
    assert!(m.detect_simulated(p, &event_epoch(1, 2, id(5)), context(), clock(103)).is_err());
    assert!(m.begin_simulated_epoch(p, 1, id(5), clock(103)).is_err());
    m.begin_simulated_epoch(p, 2, id(5), clock(104)).unwrap();
    m.detect_simulated(p, &event_epoch(3, 2, id(5)), context(), clock(105)).unwrap();
    drop(m);
    m = Manager::open_with_detection(&path, config()).unwrap();
    let s = m.detection_source(p).unwrap();
    assert_eq!(s.historical_gap_count, 1);
    assert_eq!(s.counters.abandoned_missing, 1);
    assert_eq!(s.counters.restarts, 1);
    assert!(s.historical_loss);
    // Fill current gap archive to its finite bound. No accepted evidence evicted.
    for i in 0..MAX_GAPS - 1 {
        m.begin_simulated_epoch(p, 3 + i as u64, id(6 + i as u8), clock(110 + i as u64 * 2)).unwrap();
        m.detect_simulated(p, &event_epoch(3, 3 + i as u64, id(6 + i as u8)), context(), clock(111 + i as u64 * 2))
            .unwrap();
    }
    assert!(m.begin_simulated_epoch(p, 100, id(100), clock(200)).is_err());
    drop(m);
    m = Manager::open_with_detection(&path, config()).unwrap();
    let s = m.detection_source(p).unwrap();
    assert_eq!(s.historical_gap_count, MAX_GAPS);
    assert!(s.counters.gap_exhaustions > 0);
    assert!(s.historical_loss);
}
#[test]
fn replay_conflicts_event_id_reuse_and_checkpoint_policy_change_refuse() {
    let (_dir, path, mut m, p) = setup();
    m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    let mut conflict: serde_json::Value = serde_json::from_slice(&event(1)).unwrap();
    conflict["cursor"] = 999.into();
    assert_eq!(
        m.detect_simulated(p, &serde_json::to_vec(&conflict).unwrap(), context(), clock(102)).unwrap_err().code(),
        "detection_replay_conflict"
    );
    let mut reuse: serde_json::Value = serde_json::from_slice(&event(2)).unwrap();
    reuse["event_id"] = serde_json::from_slice::<serde_json::Value>(&event(1)).unwrap()["event_id"].clone();
    assert!(m.detect_simulated(p, &serde_json::to_vec(&reuse).unwrap(), context(), clock(102)).is_err());
    assert_eq!(counter(&m, "findings"), 1);
    drop(m);
    assert!(Manager::open(&path).is_err());
    let m = Manager::open_with_detection(&path, config()).unwrap();
    assert_eq!(n(&m, "evidence"), 1);
}
#[test]
fn each_evidence_finding_checkpoint_commit_failure_rolls_back_and_retry_is_exact() {
    for (table, operation) in
        [("detection_evidence", "INSERT"), ("detection_findings", "INSERT"), ("detection_checkpoint", "UPDATE")]
    {
        let (_dir, path, mut m, p) = setup();
        let store = db(&path);
        store.execute_batch(&format!("CREATE TRIGGER inject_failure BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT,'synthetic'); END;")).unwrap();
        assert!(m.detect_simulated(p, &event(3), context(), clock(101)).is_err());
        assert_eq!((n(&m, "evidence"), counter(&m, "findings")), (0, 0));
        for table in ["detection_evidence", "detection_findings"] {
            assert_eq!(
                store.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get::<_, i64>(0)).unwrap(),
                0
            );
        }
        store.execute_batch("DROP TRIGGER inject_failure").unwrap();
        assert_eq!(n(&m, "failed_requests"), 1);
        drop(m);
        m = Manager::open_with_detection(&path, config()).unwrap();
        assert_eq!(m.detection_source(p).unwrap().counters.gaps_observed, 0);
        assert!(m.detect_simulated(p, &event(3), context(), clock(101)).unwrap().sequence_accepted);
        assert_eq!(m.detection_source(p).unwrap().counters.gaps_observed, 1);
        assert!(m.detect_simulated(p, &event(3), context(), clock(101)).unwrap().duplicate);
        assert_eq!(counter(&m, "findings"), 1);
    }
}
#[test]
fn epoch_enrollment_refusal_restart_and_diagnostic_commit_failures_are_fail_closed() {
    let (_dir, path, mut m, p) = setup();
    let store = db(&path);
    store.execute_batch("CREATE TRIGGER fail_state BEFORE UPDATE ON detection_checkpoint BEGIN SELECT RAISE(ABORT,'synthetic'); END;").unwrap();
    assert!(m.begin_simulated_epoch(p, 2, id(5), clock(101)).is_err());
    assert!(
        m.enroll_simulated(SimulatedEnrollment::trusted_local_test(id(9), 1, id(19), 1, id(2)), clock(101)).is_err()
    );
    assert!(m.refuse_detector_import(b"untrusted").is_err());
    assert!(Manager::open_with_detection(&path, config()).is_err());
    assert_eq!(m.detection_source(p).unwrap().epoch, 1);
    assert_eq!(n(&m, "refusals"), 0);
    store.execute_batch("DROP TRIGGER fail_state; CREATE TRIGGER fail_refusal BEFORE INSERT ON detection_refusals BEGIN SELECT RAISE(ABORT,'synthetic'); END;").unwrap();
    assert!(m.refuse_detector_import(b"untrusted").is_err());
    assert_eq!(n(&m, "refusals"), 0);
    store.execute_batch("DROP TRIGGER fail_refusal; CREATE TRIGGER fail_evidence BEFORE INSERT ON detection_evidence BEGIN SELECT RAISE(ABORT,'synthetic'); END;
    CREATE TRIGGER fail_diagnostic BEFORE INSERT ON detection_failures BEGIN SELECT RAISE(ABORT,'synthetic'); END;").unwrap();
    assert!(m.detect_simulated(p, &event(1), context(), clock(101)).is_err());
    assert_eq!(n(&m, "evidence"), 0);
    store.execute_batch("DROP TRIGGER fail_evidence; DROP TRIGGER fail_diagnostic").unwrap();
    m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
}
#[test]
fn checkpoint_missing_torn_oversized_wrong_version_build_policy_digest_and_members_refuse() {
    for fault in [
        "missing",
        "torn",
        "oversize",
        "version",
        "build",
        "policy",
        "digest",
        "members",
        "unknown",
        "source_count",
        "gap_count",
    ] {
        let (_dir, path, mut m, p) = setup();
        m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
        drop(m);
        let store = db(&path);
        if fault == "missing" {
            store.execute("DELETE FROM detection_checkpoint", []).unwrap();
        }
        // disposable fault only
        else {
            let body: Vec<u8> = store.query_row("SELECT body FROM detection_checkpoint", [], |r| r.get(0)).unwrap();
            let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            match fault {
                "version" => value["schema"] = "wrong.v2".into(),
                "build" => value["build"] = "0".repeat(64).into(),
                "policy" => value["policy"] = "0".repeat(64).into(),
                "unknown" => value["unexpected"] = true.into(),
                "members" => value["detector"]["detector"]["slots"] = serde_json::json!(vec![0; 4097]),
                "source_count" => value["detector"]["detector"]["sources"] = serde_json::json!([]),
                "gap_count" => value["detector"]["detector"]["liveness"]["streams"][0]["gap_count"] = 999.into(),
                _ => {}
            }
            let mut bytes = spud_proto::canonical::to_vec(&spud_proto::Value::try_from(value).unwrap());
            if fault == "torn" {
                bytes.truncate(bytes.len() / 2);
            }
            if fault == "oversize" {
                bytes = vec![b' '; MAX_CHECKPOINT_BYTES + 1];
            }
            let sha = if fault == "digest" { "0".repeat(64) } else { digest(&bytes) };
            store
                .execute("UPDATE detection_checkpoint SET body=?1,digest=?2", spud_store::rusqlite::params![bytes, sha])
                .unwrap();
        }
        assert!(Manager::open_with_detection(&path, config()).is_err(), "{fault}");
        assert_eq!(store.query_row("SELECT count(*) FROM detection_evidence", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    }
}
#[test]
fn missing_findings_evidence_or_origin_never_reconstruct_blank_healthy_state() {
    for table in ["detection_findings", "detection_evidence", "detection_origin"] {
        let (_dir, path, mut m, p) = setup();
        m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
        drop(m);
        let store = db(&path);
        store.execute(&format!("DELETE FROM {table}"), []).unwrap(); // disposable corruption only
        assert!(Manager::open_with_detection(&path, config()).is_err());
    }
}
#[test]
fn stale_concurrent_manager_cannot_overwrite_a_new_checkpoint() {
    let (_dir, path, mut m, p) = setup();
    let mut newer = Manager::open_with_detection(&path, config()).unwrap();
    assert!(m.detect_simulated(p, &event(1), context(), clock(101)).is_err());
    newer.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    assert_eq!(n(&newer, "evidence"), 1);
}
#[test]
fn finite_evidence_flood_never_evicts_and_saturation_survives_restart() {
    let (_dir, path, mut m, p) = setup();
    // The evidence budget is also finite and retains every accepted record.
    for i in 1..=MAX_DURABLE_EVIDENCE {
        m.detect_simulated(p, &event(i), context(), clock(100 + i)).unwrap();
    }
    let before = counter(&m, "findings");
    assert_eq!(n(&m, "evidence"), MAX_DURABLE_EVIDENCE);
    assert_eq!(
        m.detect_simulated(p, &event(1001), context(), clock(1101)).unwrap_err().code(),
        "detection_evidence_capacity"
    );
    drop(m);
    m = Manager::open_with_detection(&path, config()).unwrap();
    assert_eq!(n(&m, "evidence"), MAX_DURABLE_EVIDENCE);
    assert_eq!(counter(&m, "findings"), before);
    assert!(m.detect_simulated(p, &event(1), context(), clock(1000000)).unwrap().duplicate);
    assert!(m.detect_simulated(p, &event(1001), context(), clock(1102)).is_err());
    assert_eq!(n(&m, "refusals"), 2);
    let store = db(&path);
    let page_count: i64 = store.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
    let page_size: i64 = store.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
    assert!(page_count * page_size <= 32 * 1024 * 1024);
}
#[test]
fn durable_defaults_and_nonzero_model_page_config_refusal_are_explicit() {
    let (_dir, path, m, _p) = setup();
    drop(m);
    for c in [
        Config { model_per_hour: 1, ..config() },
        Config { pages_per_rule_source_15min: 1, ..config() },
        Config { qualified_model: [true; spud_detect::RULE_COUNT], ..config() },
    ] {
        assert_eq!(Manager::open_with_detection(&path, c).err().unwrap().code(), "offline_new_rule_admission_disabled");
    }
    let m = Manager::open_with_detection(&path, config()).unwrap();
    assert_eq!(counter(&m, "model_eligible"), 0);
    assert_eq!(counter(&m, "page_eligible"), 0);
    assert!(m.detection_findings(0).is_err());
    assert!(m.detection_findings(101).is_err());
}

#[test]
fn independent_finding_saturation_is_counted_without_suppressing_evidence() {
    let cfg = Config { max_keys: 4, keys_per_source: 4, integrity_reserved_keys: 1, ..config() };
    let (_dir, path, mut m, p) = setup_config(cfg);
    for i in 1..=8 {
        let mut e: serde_json::Value = serde_json::from_slice(&event(i)).unwrap();
        e["target"] = serde_json::to_value(id(i as u8)).unwrap();
        m.detect_simulated(p, &serde_json::to_vec(&e).unwrap(), context(), clock(100 + i)).unwrap();
    }
    assert_eq!(n(&m, "evidence"), 8);
    assert_eq!(n(&m, "findings"), 3);
    assert_eq!(counter(&m, "finding_refused"), 5);
    drop(m);
    m = Manager::open_with_detection(&path, cfg).unwrap();
    assert_eq!(counter(&m, "finding_refused"), 5);
    let view = spudd::runtime::ReadView::open(&path).unwrap();
    let query = view.detection(100).unwrap();
    assert_eq!(query.get("evidence"), Some(&8.into()));
    assert_eq!(query.get("findings").unwrap().as_array().unwrap().len(), 3);
    assert_eq!(query.get("health").unwrap().as_str(), Some("unknown_read_only_snapshot"));
}
#[test]
fn partial_checkpoint_rollback_is_detected_and_retained_logs_are_unchanged() {
    let (_dir, path, mut m, p) = setup();
    m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    let store = db(&path);
    let (body, sha): (Vec<u8>, String) =
        store.query_row("SELECT body,digest FROM detection_checkpoint", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    m.detect_simulated(p, &event(2), context(), clock(102)).unwrap();
    drop(m);
    store
        .execute("UPDATE detection_checkpoint SET body=?1,digest=?2", spud_store::rusqlite::params![body, sha])
        .unwrap();
    assert!(Manager::open_with_detection(&path, config()).is_err());
    assert_eq!(store.query_row("SELECT count(*) FROM detection_evidence", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
}
#[test]
fn disabled_default_detector_still_retains_and_restores_evidence_with_zero_findings() {
    let (_dir, path, m, _p) = setup();
    drop(m);
    // Use a separate fresh state, not a policy reset of the existing detector.
    let fresh = path.parent().unwrap().join("offline-manager-default");
    std::fs::create_dir(&fresh).unwrap();
    std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut m = Manager::open(&fresh).unwrap();
    let p =
        m.enroll_simulated(SimulatedEnrollment::trusted_local_test(id(1), 1, id(10), 1, id(2)), clock(100)).unwrap();
    m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    drop(m);
    let m = Manager::open(&fresh).unwrap();
    assert_eq!(n(&m, "evidence"), 1);
    assert_eq!(n(&m, "findings"), 0);
    assert_eq!(m.detection_status().unwrap().get("rules_enabled"), Some(&false.into()));
}

#[test]
fn pending_stimulus_survives_restart_and_spooled_cursor_cannot_satisfy_it() {
    let (_dir, path, mut m, p) = setup();
    m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    m.expect_simulated_progress(p, 2, clock(101)).unwrap();
    drop(m);
    m = Manager::open_with_detection(&path, config()).unwrap();
    m.detect_simulated(p, &event(2), SimulatedContext::trusted_local_test(Delivery::Spooled, true), clock(103))
        .unwrap();
    assert_eq!(m.detection_source(p).unwrap().health, Health::Unknown);
    let mut live: serde_json::Value = serde_json::from_slice(&event(3)).unwrap();
    live["cursor"] = 1.into();
    m.detect_simulated(p, &serde_json::to_vec(&live).unwrap(), context(), clock(104)).unwrap();
    assert_eq!(m.detection_source(p).unwrap().health, Health::AliveButStalled);
    m.detect_simulated(p, &event(4), context(), clock(105)).unwrap();
    assert_eq!(m.detection_source(p).unwrap().health, Health::Alive);
}
#[test]
fn checkpoint_corruption_during_runtime_cannot_ack_duplicate_or_new_input() {
    let (_dir, path, mut m, p) = setup();
    m.detect_simulated(p, &event(1), context(), clock(101)).unwrap();
    let store = db(&path);
    store.execute("UPDATE detection_checkpoint SET body=x'00'", []).unwrap();
    assert!(m.detect_simulated(p, &event(1), context(), clock(102)).is_err());
    assert!(m.detect_simulated(p, &event(2), context(), clock(102)).is_err());
    assert_eq!(n(&m, "evidence"), 1);
    assert_eq!(n(&m, "failed_requests"), 2);
}
#[test]
fn reenrollment_after_restart_is_not_a_counter_or_epoch_reset() {
    let (_dir, path, mut m, p) = setup();
    m.detect_simulated(p, &event(3), context(), clock(101)).unwrap();
    drop(m);
    m = Manager::open_with_detection(&path, config()).unwrap();
    assert!(
        m.enroll_simulated(SimulatedEnrollment::trusted_local_test(id(1), 1, id(10), 100, id(5)), clock(102)).is_err()
    );
    let source = m.detection_source(p).unwrap();
    assert_eq!(source.epoch, 1);
    assert_eq!(source.counters.gaps_observed, 1);
    assert!(source.historical_loss);
    assert_eq!(source.highest, 3);
}
