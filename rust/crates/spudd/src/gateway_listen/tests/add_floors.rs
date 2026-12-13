//! The offline floors command. These tests sit under `gateway_listen::tests` for its lint level.
use super::super::add_floors::{FENCE_STAGE, INTENT, Intent, Step, audit, decode, json, migrate as migrate_with, store};
use super::super::*;
use crate::runtime::Manager;
use spud_wire::msg::{Hello, StreamCursor};
use std::{
    cell::Cell,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    process::Command,
};

fn migrate(
    cfg: &Config,
    request: &Path,
    expected_sha: Option<&str>,
    step: impl Fn(Step) -> Result<()>,
) -> Result<()> {
    migrate_with(cfg, None, request, expected_sha, step)
}

fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn set_up(root: &Path, split: bool) -> (Config, PathBuf, String) {
    let state = root.join("fixture-state");
    private_dir(&state);
    write_private_file_atomic(&state.join(MARKER_NAME), MARKER).unwrap();
    private_dir(&state.join(STORE_NAME));
    let config = Config::parse(&settings(root, &state, split)).unwrap();
    let row = StoredDevice {
        status: "active".into(),
        device: "11".repeat(32),
        asset: "sensor-a".into(),
        detector_device: "22".repeat(16),
        enrollment: "33".repeat(16),
        boot: "44".repeat(16),
        target: "55".repeat(16),
        vantage: "66".repeat(16),
        epoch: 1,
        policy: "77".repeat(32),
        generation: 1,
        sources: BTreeMap::from([("tail".into(), "high".into())]),
        fingerprint: "88".repeat(32),
    };
    let home = RegistryHome::of(&config);
    private_dir(audit_path(&home).parent().unwrap());
    let _lock = home.lock().unwrap();
    let mut registry = RegistryFile::blank();
    registry.devices.push(row.clone());
    home.write(&registry).unwrap();
    write_private_file_atomic(&home.private_dir().join(AUDIT_NAME), b"legacy audit fixture\n").unwrap();
    let e = row.to_enrollment().unwrap();
    let hello = Hello {
        versions: vec![1],
        device: e.device,
        epoch: 1,
        pin_generation: 1,
        policy_digest: e.policy.clone(),
        agent_version: "fixture".into(),
        boot_id: "boot".into(),
        streams: vec![StreamCursor {
            stream: spud_wire::ids::StreamName::new("telemetry").unwrap(),
            acked_through: 0,
            highest_seq: 0,
        }],
        limits: Default::default(),
    };
    let mut manager = Manager::open_gateway_store(&state.join(STORE_NAME)).unwrap();
    manager.verified_hello(&e, &hello).unwrap();
    let request = root.join("floors.json");
    let bytes = serde_json::to_vec(&serde_json::json!({"devices": [{
        "device": row.device,
        "expected_sha256": registry_sha(&json(&row).unwrap()),
        "sources": {"net": "high", "pull": "low", "blackbox": "low"}
    }]}))
    .unwrap();
    write_private_file_atomic(&request, &bytes).unwrap();
    (config, request, registry_sha(&bytes))
}

fn settings(root: &Path, state: &Path, split: bool) -> String {
    let mut text = format!(
        "state_dir={state:?}\nlisten='127.0.0.1:31001'\nca_file='/fixtures/ca'\ncertificate_file='/fixtures/cert'\nprivate_key_file='/fixtures/key'"
    );
    if split {
        let registry = root.join("fixture-registry");
        if !registry.exists() {
            private_dir(&registry);
            private_dir(&registry.join(PRIVATE_NAME));
        }
        text.push_str(&format!("\nregistry_dir={registry:?}"));
    }
    text
}

fn inject(config: &Config, request: &Path, sha: &str, phase: Step) {
    assert_eq!(
        migrate(config, request, Some(sha), |step| {
            if step == phase { Err(Error::new("injected_floor_crash")) } else { Ok(()) }
        })
        .unwrap_err()
        .code(),
        "injected_floor_crash"
    );
}

fn root_fixture() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn audit_path(home: &RegistryHome) -> PathBuf {
    home.dir
        .with_file_name(format!("{}.floors-audit", home.dir.file_name().unwrap().to_str().unwrap()))
        .join("audit.log")
}

#[tokio::test]
#[ignore = "needs a root user namespace"]
async fn floor_intent_recovers_with_atomic_companion_audit_in_both_layouts() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    for split in [false, true] {
        for phase in
            [Step::Intent, Step::Store, Step::Registry, Step::AuditBefore, Step::AuditStaged, Step::AuditPublished]
        {
            let root = root_fixture();
            let (config, request, sha) = set_up(root.path(), split);
            let home = RegistryHome::of(&config);
            let legacy = home.private_dir().join(AUDIT_NAME);
            let original = fs::read(&legacy).unwrap();
            let audit = audit_path(&home);
            inject(&config, &request, &sha, phase);
            let path = home.private_dir().join(INTENT);
            let intent = decode::<Intent>(&fs::read(&path).unwrap(), "floor_intent_invalid").unwrap();
            assert_eq!(audit.exists(), phase == Step::AuditPublished);
            if phase == Step::AuditStaged {
                let stage = audit.with_file_name(".audit.log.stage");
                assert!(stage.exists());
                // A torn temporary is disposable. The published stream has no partial tail.
                fs::write(stage, b"partial").unwrap();
            }
            let refused = super::super::start(config.clone()).await.err();
            assert_eq!(refused.as_ref().map(Error::code), Some("gateway_state_refused"), "start with unfinished intent");
            assert_eq!(migrate(&config, &request, None, |_| Ok(())).unwrap_err().code(), "floor_pending_intent");
            migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
            assert!(!path.exists());
            super::super::require_state_dir(&config.state_dir).unwrap();
            assert_eq!(fs::read(&audit).unwrap(), intent.audit.as_bytes());
            assert_eq!(fs::read(legacy).unwrap(), original);
            assert!(!audit.with_file_name(".audit.log.stage").exists());
            let registry = super::super::load_registry(&home.dir).unwrap();
            assert_eq!(registry.devices.first().unwrap().sources.get("net").unwrap(), "high");
            let _manager = Manager::open_gateway_store(&config.state_dir.join(STORE_NAME)).unwrap();
        }
    }
}

#[test]
#[ignore = "requires the staged a468aef6 executable under rust/target/baseline"]
fn floor_intent_real_baseline_refuses_start() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let baseline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/baseline/spudd-a468aef6");
    assert_eq!(
        registry_sha(&fs::read(&baseline).unwrap()),
        "edbe5b96d95f89697154b35ecd1b54dc0d72b0eeab4c226dce616f685cd9a57e",
    );
    for split in [false, true] {
        let root = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let (config, request, sha) = set_up(root.path(), split);
        inject(&config, &request, &sha, Step::Store);
        let path = root.path().join("gateway.toml");
        let text = settings(root.path(), &config.state_dir, split);
        write_private_file_atomic(&path, text.as_bytes()).unwrap();
        let old = Command::new(&baseline).arg("gateway").arg("--config").arg(path).output().unwrap();
        assert_eq!(old.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&old.stderr).contains("gateway_state_refused"));
        migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
    }
}

thread_local! {
    static FAIL_SYNC: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(in crate::gateway_listen) fn before_sync() -> Result<()> {
    FAIL_SYNC.with(|calls| {
        if let Some(count) = calls.get() {
            calls.set(Some(count + 1));
            return Err(Error::new("floor_store_sync"));
        }
        Ok(())
    })
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_store_sync_fences_apply_and_no_update_recovery() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (config, request, sha) = set_up(root.path(), true);
    let home = RegistryHome::of(&config);
    let registry = home.dir.join(REGISTRY_NAME);
    let before = fs::read(&registry).unwrap();
    for count in 1..=2 {
        FAIL_SYNC.with(|calls| calls.set(Some(count - 1)));
        let result = migrate(&config, &request, Some(&sha), |_| Ok(()));
        assert_eq!(FAIL_SYNC.with(|calls| calls.replace(None)), Some(count));
        assert_eq!(result.unwrap_err().code(), "floor_store_sync");
        assert_eq!(fs::read(&registry).unwrap(), before);
        assert!(config.state_dir.join(INTENT).exists());
        assert!(home.private_dir().join(INTENT).exists());
    }
    migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
    assert_ne!(fs::read(registry).unwrap(), before);
    assert!(!config.state_dir.join(INTENT).exists());
}

fn queue(config: &Config) -> PathBuf {
    config.state_dir.join(STORE_NAME).join("gateway-queue.sqlite")
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_revision_reserves_sixteen_ordinary_writes() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (config, request, sha) = set_up(root.path(), false);
    let db = spud_store::rusqlite::Connection::open(queue(&config)).unwrap();
    let set_revision = |revision: i64| {
        db.execute("UPDATE detection_checkpoint SET revision=?1", [revision]).unwrap();
    };
    set_revision(i64::MAX - 16);
    assert_eq!(migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(), "floor_revision_headroom");
    assert!(!config.state_dir.join(INTENT).exists());
    set_revision(i64::MAX - 17);
    // Simulate a racing ordinary startup consuming one revision after preflight.
    let result = migrate(&config, &request, Some(&sha), |step| {
        if step == Step::Intent {
            set_revision(i64::MAX - 16);
        }
        Ok(())
    });
    assert_eq!(result.unwrap_err().code(), "floor_revision_headroom");
    assert!(!config.state_dir.join(INTENT).exists());
    // The reserved range still permits ordinary open. Use a fresh fixture for
    // the live boundary so no revision is reset during recovery.
    let _manager = Manager::open_gateway_store(&config.state_dir.join(STORE_NAME)).unwrap();
    let next_root = root_fixture();
    let (config, request, sha) = set_up(next_root.path(), false);
    let db = spud_store::rusqlite::Connection::open(queue(&config)).unwrap();
    db.execute("UPDATE detection_checkpoint SET revision=?1", [i64::MAX - 17]).unwrap();
    migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
    let revision = || db.query_row("SELECT revision FROM detection_checkpoint", [], |row| row.get::<_, i64>(0)).unwrap();
    assert_eq!(revision(), i64::MAX - 16);
    migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
    assert_eq!(revision(), i64::MAX - 16);
    let _manager = Manager::open_gateway_store(&config.state_dir.join(STORE_NAME)).unwrap();
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_split_sentinel_recovers_unpublished_stage() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (config, request, sha) = set_up(root.path(), true);
    inject(&config, &request, &sha, Step::FenceStaged);
    let stage = config.state_dir.join(FENCE_STAGE);
    assert_eq!(fs::metadata(&stage).unwrap().mode() & 0o7777, 0o600);
    assert!(!config.state_dir.join(INTENT).exists());
    // A death immediately after exclusive creation under a restrictive umask.
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o000)).unwrap();
    migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
    assert!(!stage.exists());
    assert!(!config.state_dir.join(INTENT).exists());
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_preview_refuses_wal_hot_journal_and_swapped_state() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (config, request, _) = set_up(root.path(), true);
    let db_path = queue(&config);
    let db = spud_store::rusqlite::Connection::open(&db_path).unwrap();
    let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0)).unwrap();
    assert_eq!(mode, "wal");
    drop(db);
    let db_path = spud_store::DbPath::new(db_path).unwrap();
    assert!(!db_path.companion("-shm").exists());
    assert_eq!(migrate(&config, &request, None, |_| Ok(())).unwrap_err().code(), "floor_store_wal");
    assert!(!db_path.companion("-shm").exists());
    assert!(!db_path.companion("-wal").exists());

    let db = spud_store::rusqlite::Connection::open(&db_path).unwrap();
    let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0)).unwrap();
    assert_eq!(mode, "delete");
    drop(db);
    let journal = db_path.companion("-journal");
    let header = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    let mut rollback = vec![0; 1024];
    rollback.get_mut(..8).unwrap().copy_from_slice(&header);
    write_private_file_atomic(&journal, &rollback).unwrap();
    let before = fs::read(&db_path).unwrap();
    assert_eq!(migrate(&config, &request, None, |_| Ok(())).unwrap_err().code(), "floor_store_hot_journal");
    assert_eq!(fs::read(&db_path).unwrap(), before);
    assert_eq!(fs::read(journal).unwrap(), rollback);

    let owner = store::StateOwner::of(&config.state_dir).unwrap();
    fs::rename(&config.state_dir, root.path().join("old-state")).unwrap();
    private_dir(&config.state_dir);
    let job = store::Job { phase: store::Phase::Check, state_identity: owner.identity(), rows: Vec::new() };
    assert_eq!(owner.run(&config.state_dir, &job).unwrap_err().code(), "floor_state_changed");
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_companion_requires_safe_parent_and_reuses_recorded_inode() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (config, request, sha) = set_up(root.path(), true);
    let home = RegistryHome::of(&config);
    let request_dir = root_fixture();
    let moved_request = request_dir.path().join("request");
    fs::copy(&request, &moved_request).unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o720)).unwrap();
    assert_eq!(migrate(&config, &moved_request, Some(&sha), |_| Ok(())).unwrap_err().code(), "floor_audit_parent");
    assert!(!home.private_dir().join(INTENT).exists());
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    inject(&config, &request, &sha, Step::Intent);
    let audit = audit_path(&home);
    let dir = audit.parent().unwrap();
    let saved = root.path().join("saved-audit");
    fs::rename(dir, &saved).unwrap();
    private_dir(dir);
    assert_eq!(migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(), "floor_audit_identity");
    fs::remove_dir(dir).unwrap();
    fs::rename(saved, dir).unwrap();
    migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_foreign_stage_refuses_before_intent_and_recovery_writes() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    for (location, name, code) in [
        ("companion", ".audit.log.stage", "floor_audit_stage_foreign"),
        ("state", FENCE_STAGE, "floor_fence_stage_foreign"),
        ("private", ".gateway-floors.intent.tmp-123-0", "floor_intent_temp_foreign"),
    ] {
        let root = root_fixture();
        let (config, request, sha) = set_up(root.path(), true);
        let home = RegistryHome::of(&config);
        let audit = audit_path(&home);
        let stage = match location {
            "state" => config.state_dir.join(name),
            "private" => home.private_dir().join(name),
            _ => audit.with_file_name(name),
        };
        let snapshot = || (fs::read(home.dir.join(REGISTRY_NAME)).unwrap(), fs::read(queue(&config)).unwrap());
        let before = snapshot();
        let fence = config.state_dir.join(INTENT);
        let intent = home.private_dir().join(INTENT);
        private_dir(&stage);
        assert_eq!(migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(), code);
        assert_eq!(snapshot(), before);
        assert!(!fence.exists());
        assert!(!intent.exists());
        fs::remove_dir(&stage).unwrap();

        inject(&config, &request, &sha, Step::Intent);
        private_dir(&stage);
        let saved_intent = fs::read(&intent).unwrap();
        assert_eq!(migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(), code);
        assert_eq!(snapshot(), before);
        assert!(fence.exists());
        assert_eq!(fs::read(&intent).unwrap(), saved_intent);

        fs::rename(&stage, root.path().join("saved-foreign-stage")).unwrap();
        migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
        assert!(!fence.exists());
        assert!(!intent.exists());
        assert_eq!(super::super::load_registry(&home.dir).unwrap().devices.first().unwrap().sources.get("net").unwrap(), "high");
        assert!(audit.is_file());
    }
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_registry_collision_preserves_entry_and_recovers() {
    use super::super::REGISTRY_TEMP_NANOS;

    assert_eq!(current_uid(), 0, "run in a root user namespace");
    for symlink in [false, true] {
        let root = root_fixture();
        let (mut config, request, sha) = set_up(root.path(), true);
        let home = RegistryHome::of(&config);
        let temporary = |suffix| home.dir.join(format!(".{REGISTRY_NAME}.tmp-{}-{suffix}", std::process::id()));
        let occupied = temporary(42);
        let target = root.path().join("fixture-input");
        let input = if symlink {
            private_dir(&target);
            std::os::unix::fs::symlink(&target, &occupied).unwrap();
            config.ca_file = occupied.join("ca");
            target.join("ca")
        } else {
            occupied.clone()
        };
        fs::write(&input, b"retained").unwrap();
        let inode = fs::symlink_metadata(&occupied).unwrap().ino();
        let assert_retained = || {
            let entry = fs::symlink_metadata(&occupied).unwrap();
            assert_eq!(entry.ino(), inode);
            if symlink {
                assert!(entry.is_symlink());
                assert_eq!(fs::read_link(&occupied).unwrap(), target);
                assert_eq!(fs::read(&config.ca_file).unwrap(), b"retained");
            } else {
                assert!(entry.is_file());
            }
            assert_eq!(fs::read(&input).unwrap(), b"retained");
        };
        let registry = home.dir.join(REGISTRY_NAME);
        let before = fs::read(&registry).unwrap();
        let fence = config.state_dir.join(INTENT);
        let intent = home.private_dir().join(INTENT);
        let audit = audit_path(&home);

        REGISTRY_TEMP_NANOS.with(|next| next.set(Some(42)));
        assert_eq!(
            migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(),
            "manager_io_failure"
        );
        assert_retained();
        assert_eq!(fs::read(&registry).unwrap(), before);
        assert!(fence.is_file());
        let saved = decode::<Intent>(&fs::read(&intent).unwrap(), "floor_intent_invalid").unwrap();
        assert!(!audit.exists());

        REGISTRY_TEMP_NANOS.with(|next| next.set(Some(43)));
        migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
        assert_retained();
        assert!(!temporary(43).exists());
        assert!(!fence.exists());
        assert!(!intent.exists());
        assert_eq!(super::super::load_registry(&home.dir).unwrap().devices.first().unwrap().sources.get("net").unwrap(), "high");
        assert_eq!(fs::read(&audit).unwrap(), saved.audit.as_bytes());
    }
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_protects_configured_ack_inode_and_allows_absence() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (mut config, request, sha) = set_up(root.path(), true);
    let home = RegistryHome::of(&config);
    let ack_dir = root.path().join("fixture-ack");
    private_dir(&ack_dir);
    let ack_file = ack_dir.join("consumer-ack.json");
    config.consumer = Some(super::super::ConsumerConfig {
        export_dir: root.path().join("fixture-export"),
        ack_file: ack_file.clone(),
        uid: 1,
    });
    migrate(&config, &request, None, |_| Ok(())).unwrap();
    assert!(!ack_file.exists());

    fs::write(&ack_file, b"retained").unwrap();
    let occupied = home.dir.join(".registry.json.tmp-123-0");
    fs::hard_link(&ack_file, &occupied).unwrap();
    let registry = home.dir.join(REGISTRY_NAME);
    let before = fs::read(&registry).unwrap();
    for confirm in [None, Some(sha.as_str())] {
        assert_eq!(migrate(&config, &request, confirm, |_| Ok(())).unwrap_err().code(), "floor_cleanup_is_input");
        assert_eq!(fs::read(&ack_file).unwrap(), b"retained");
        assert_eq!(fs::read(&occupied).unwrap(), b"retained");
        assert_eq!(fs::read(&registry).unwrap(), before);
        assert!(!config.state_dir.join(INTENT).exists());
        assert!(!home.private_dir().join(INTENT).exists());
    }
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_companion_requires_preexisting_private_root_directory() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (config, request, sha) = set_up(root.path(), true);
    let home = RegistryHome::of(&config);
    let audit = audit_path(&home);
    let dir = audit.parent().unwrap();
    let snapshot = || {
        [home.dir.join(REGISTRY_NAME), queue(&config), home.private_dir().join(AUDIT_NAME)]
            .map(|p| fs::read(p).unwrap())
    };
    let before = snapshot();
    let refused = || {
        for confirm in [None, Some(sha.as_str())] {
            assert_eq!(migrate(&config, &request, confirm, |_| Ok(())).unwrap_err().code(), "floor_audit_directory");
            assert_eq!(snapshot(), before);
            assert!(!home.private_dir().join(INTENT).exists());
            assert!(!config.state_dir.join(INTENT).exists());
            assert!(!config.state_dir.join(FENCE_STAGE).exists());
        }
    };

    fs::remove_dir(dir).unwrap();
    refused();
    assert!(!dir.exists());
    std::os::unix::fs::symlink(&config.state_dir, dir).unwrap();
    refused();
    assert!(fs::symlink_metadata(dir).unwrap().is_symlink());
    fs::remove_file(dir).unwrap();
    private_dir(dir);
    for mode in [0o750, 0o2750, 0o500, 0o000] {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        let metadata = || {
            let m = fs::metadata(dir).unwrap();
            (m.dev(), m.ino(), m.uid(), m.gid(), m.mode(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec())
        };
        let before = metadata();
        refused();
        assert_eq!(metadata(), before);
        // Restore access in the fixture only, to inspect its contents.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(fs::read_dir(dir).unwrap().next().is_none());
        write_private_file_atomic(&audit, b"retained audit\n").unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        let before = metadata();
        refused();
        assert_eq!(metadata(), before);
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(&audit).unwrap(), b"retained audit\n");
        fs::remove_file(&audit).unwrap();
    }

    inject(&config, &request, &sha, Step::Intent);
    fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).unwrap();
    let intent = home.private_dir().join(INTENT);
    let saved = fs::read(&intent).unwrap();
    assert_eq!(migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(), "floor_audit_directory");
    assert_eq!(snapshot(), before);
    assert_eq!(fs::read(&intent).unwrap(), saved);
    assert!(config.state_dir.join(INTENT).exists());
    assert_eq!(fs::metadata(dir).unwrap().mode() & 0o7777, 0o750);
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
    assert!(audit.is_file());
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_companion_reserves_configured_paths_before_apply_and_recovery() {
    use std::os::unix::fs::symlink;

    assert_eq!(current_uid(), 0, "run in a root user namespace");
    let root = root_fixture();
    let (mut config, request, sha) = set_up(root.path(), true);
    let home = RegistryHome::of(&config);
    let audit = audit_path(&home);
    let companion = audit.parent().unwrap();
    let export = root.path().join("export");
    let alias = root.path().join("ack-dir");
    symlink(companion, &alias).unwrap();
    let consumer = |ack_file| super::super::ConsumerConfig { export_dir: export.clone(), ack_file, uid: 1 };
    let intent = home.private_dir().join(INTENT);
    let fence = config.state_dir.join(INTENT);
    let db_path = queue(&config);
    let snapshot = || {
        [home.dir.join(REGISTRY_NAME), db_path.clone(), home.private_dir().join(AUDIT_NAME)]
            .map(|p| fs::read(p).unwrap())
    };
    let before = snapshot();

    for ack_file in [companion.to_owned(), audit.clone(), alias.join("consumer-ack.json")] {
        config.consumer = Some(consumer(ack_file));
        for confirm in [None, Some(sha.as_str())] {
            assert_eq!(migrate(&config, &request, confirm, |_| Ok(())).unwrap_err().code(), "floor_audit_occupied");
            assert!(!intent.exists());
            assert!(!fence.exists());
        }
    }
    config.consumer = None;
    for path in [companion.join("."), audit.clone()] {
        config.pull_inbox_dir = Some(path);
        for confirm in [None, Some(sha.as_str())] {
            assert_eq!(migrate(&config, &request, confirm, |_| Ok(())).unwrap_err().code(), "floor_audit_occupied");
        }
    }
    config.pull_inbox_dir = Some(root.path().join("optional-inbox"));
    migrate(&config, &request, None, |_| Ok(())).unwrap();
    config.pull_inbox_dir = Some(request.join("inbox"));
    migrate(&config, &request, None, |_| Ok(())).unwrap();
    assert!(!intent.exists());
    assert!(!fence.exists());
    assert!(!audit.exists());

    inject(&config, &request, &sha, Step::Intent);
    let saved = fs::read(&intent).unwrap();
    config.consumer = Some(consumer(alias.join("consumer-ack.json")));
    assert_eq!(migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(), "floor_audit_occupied");
    config.consumer = None;

    let dangling = root.path().join("dangling");
    symlink(root.path().join("missing"), &dangling).unwrap();
    config.pull_inbox_dir = Some(dangling.join("child"));
    assert_eq!(migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap_err().code(), "floor_config_alias_dangling");
    assert_eq!(snapshot(), before);
    assert_eq!(fs::read(&intent).unwrap(), saved);
    assert!(fence.exists());

    config.pull_inbox_dir = None;
    migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
    assert!(!intent.exists());
    assert!(!fence.exists());
    assert_eq!(fs::read(audit).unwrap(), decode::<Intent>(&saved, "floor_intent_invalid").unwrap().audit.as_bytes());
}

#[test]
#[ignore = "needs a root user namespace"]
fn floor_companion_rechecks_pin_before_audit_publication() {
    assert_eq!(current_uid(), 0, "run in a root user namespace");
    for swapped_at in [Step::AuditBefore, Step::AuditStaged] {
        let root = root_fixture();
        let (config, request, sha) = set_up(root.path(), true);
        let home = RegistryHome::of(&config);
        let audit = audit_path(&home);
        let dir = audit.parent().unwrap();
        let saved = root.path().join("saved-audit");
        let original = fs::metadata(dir).unwrap();
        let inode = original.ino();
        let identity = audit::directory(dir).unwrap().identity;
        let error = migrate(&config, &request, Some(&sha), |step| {
            if step == swapped_at {
                fs::rename(dir, &saved).unwrap();
                private_dir(dir);
            }
            Ok(())
        }).unwrap_err();
        assert_eq!(error.code(), "floor_audit_identity");
        let intent = home.private_dir().join(INTENT);
        assert_eq!(decode::<Intent>(&fs::read(&intent).unwrap(), "floor_intent_invalid").unwrap().audit_dir, identity);
        assert!(config.state_dir.join(INTENT).exists());
        assert!(fs::read_dir(dir).unwrap().next().is_none());
        assert!(!saved.join("audit.log").exists());
        assert_eq!(saved.join(".audit.log.stage").exists(), swapped_at == Step::AuditStaged);
        fs::remove_dir(dir).unwrap();
        fs::rename(saved, dir).unwrap();
        migrate(&config, &request, Some(&sha), |_| Ok(())).unwrap();
        assert_eq!(fs::metadata(dir).unwrap().ino(), inode);
        assert!(audit.is_file());
        assert!(!intent.exists());
        assert!(!config.state_dir.join(INTENT).exists());
    }
}
