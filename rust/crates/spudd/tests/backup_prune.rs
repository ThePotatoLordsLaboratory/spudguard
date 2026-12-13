#![forbid(unsafe_code)]
use spud_proto::types::Timestamp;
use spudd::{
    backup_prune::prune_backups,
    follow::Start,
    live::{Live, LiveOptions, DEFAULT_HEADROOM_EVENTS},
    live_backup::{backup_live, restore_snapshot, verify_snapshot, BackupOptions, OBJECTS_DIR, SNAPSHOTS_DIR},
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::SystemTime,
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_800_000_500;
const HOLD: i64 = 21_600;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn alerts(from: u32, n: u32) -> Vec<String> {
    (from..from + n)
        .map(|i| {
            format!(
                r#"{{"timestamp": {}, "agent": {{"id": "999", "name": "lab-client-01"}}, "rule": {{"id": "900000", "level": 10, "description": "authentication_failures", "groups": []}}, "decoder": {{"name": "shadow-fixture"}}, "full_log": "Simulated failure {i}.", "location": "fixture"}}"#,
                1_800_001_000 + u64::from(i)
            )
        })
        .collect()
}
fn append(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        file.write_all(line.as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}
struct Setup {
    dir: tempfile::TempDir,
    state: std::path::PathBuf,
}
fn sealed_setup() -> Setup {
    let dir = private_dir();
    let source = dir.path().join("alerts.json");
    let state = dir.path().join("shadow-manager-prune");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    append(&source, &alerts(0, 13));
    let options = LiveOptions {
        source,
        review: None,
        publication: Default::default(),
        state: state.clone(),
        start: Start::Beginning,
        hot_seconds: HOLD,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut live = Live::open(options, &SITE, SITE.collector_id(), at(0)).unwrap();
    for _ in 0..4 {
        live.poll(at(1)).unwrap();
    }
    live.upkeep(at(2)).unwrap();
    live.upkeep(at(HOLD + 60)).unwrap();
    live.close(at(HOLD + 61)).unwrap();
    Setup { dir, state }
}
fn snapshot_names(out: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(out.join(SNAPSHOTS_DIR))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}
fn backups(s: &Setup, n: u32) -> std::path::PathBuf {
    let out = s.dir.path().join("backup");
    for i in 0..n {
        backup_live(&s.state, &out, &BackupOptions::new(T0 + i64::from(i))).unwrap();
    }
    out
}

#[test]
fn dry_run_changes_nothing() {
    let s = sealed_setup();
    let out = backups(&s, 3);
    let before = snapshot_names(&out);
    let report = prune_backups(&out, 2, false, SystemTime::now()).unwrap();
    assert_eq!(before, snapshot_names(&out));
    assert_eq!(report.removed.len(), 1);
    assert_eq!(report.bytes_freed, 0);
}

#[test]
fn apply_keeps_newest_and_objects() {
    let s = sealed_setup();
    let out = backups(&s, 3);
    let objects_before = fs::read_dir(out.join(OBJECTS_DIR)).unwrap().count();
    let report = prune_backups(&out, 2, true, SystemTime::now()).unwrap();
    assert_eq!(report.kept.len(), 2);
    assert_eq!(report.removed.len(), 1);
    assert_eq!(fs::read_dir(out.join(OBJECTS_DIR)).unwrap().count(), objects_before);
    verify_snapshot(&out.join(SNAPSHOTS_DIR).join(&report.kept[0]), false).unwrap();
}

#[test]
fn damaged_newest_blocks_pruning() {
    let s = sealed_setup();
    let out = backups(&s, 2);
    let names = snapshot_names(&out);
    let latest = out.join(SNAPSHOTS_DIR).join(names.last().unwrap());
    let queue = latest.join("shadow-queue.sqlite");
    let mut bytes = fs::read(&queue).unwrap();
    bytes[4000] ^= 0x33;
    fs::write(&queue, &bytes).unwrap();
    let report = prune_backups(&out, 2, true, SystemTime::now()).unwrap();
    assert!(report.removed.is_empty());
    assert!(report.skipped.values().any(|v| v.contains("verify")));
    assert_eq!(snapshot_names(&out).len(), 2);
}

#[test]
fn held_lock_reports_backup_busy() {
    let s = sealed_setup();
    let out = backups(&s, 1);
    let path = out.join("backup.lock");
    let file = spud_store::fs::open_regular_reader(&path).unwrap();
    file.try_lock().unwrap();
    assert_eq!(prune_backups(&out, 2, false, SystemTime::now()).unwrap_err().code(), "backup_busy");
}

#[test]
fn restore_from_kept_snapshot_after_prune() {
    let s = sealed_setup();
    let out = backups(&s, 3);
    let report = prune_backups(&out, 2, true, SystemTime::now()).unwrap();
    let kept = out.join(SNAPSHOTS_DIR).join(report.kept.first().unwrap());
    let restored = s.dir.path().join("shadow-manager-restored");
    restore_snapshot(&kept, &restored).unwrap();
}

/// After the clock steps back, a new snapshot's name sorts first. Pruning goes by the order the
/// snapshots were published, and never removes the one the last backup named, so the backup just
/// taken survives and the oldest published goes (ops review F5).
#[test]
fn after_the_clock_steps_back_the_backup_just_taken_is_kept() {
    let s = sealed_setup();
    let out = backups(&s, 3);
    let published: Vec<String> = snapshot_names(&out);
    // The clock is a day behind: the new snapshot's name is the smallest.
    let behind = backup_live(&s.state, &out, &BackupOptions::new(T0 - 86_400)).unwrap();
    let new_name = behind.snapshot.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(snapshot_names(&out).first(), Some(&new_name), "its name sorts first");
    let report = prune_backups(&out, 3, true, SystemTime::now()).unwrap();
    assert_eq!(report.removed, vec![published[0].clone()], "the oldest published goes: {report:?}");
    assert!(snapshot_names(&out).contains(&new_name));
    assert_eq!(report.kept.last(), Some(&new_name), "the newest published is kept last");
    // A second night still behind: both nights' snapshots are kept over the older ones.
    let second = backup_live(&s.state, &out, &BackupOptions::new(T0 - 86_400 + 10)).unwrap();
    let second_name = second.snapshot.file_name().unwrap().to_string_lossy().into_owned();
    let report = prune_backups(&out, 3, true, SystemTime::now()).unwrap();
    assert_eq!(report.removed, vec![published[1].clone()], "{report:?}");
    assert!(snapshot_names(&out).contains(&new_name) && snapshot_names(&out).contains(&second_name));
    // Without the order file (an older build's destination), the marker still protects the
    // newest; the others go by name as before.
    fs::remove_file(out.join(spudd::live_backup::PUBLISH_ORDER_FILE)).unwrap();
    let report = prune_backups(&out, 2, true, SystemTime::now()).unwrap();
    assert!(snapshot_names(&out).contains(&second_name), "{report:?}");
    assert_eq!(snapshot_names(&out).len(), 2);
}
