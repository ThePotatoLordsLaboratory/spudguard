//! A running live-shadow state is backed up while alerts keep arriving, checked, restored,
//! and resumed without losing or repeating a case. Sealed parts are copied once; damage to
//! any copied byte is found; restore never writes over existing state; and a snapshot
//! written by another build still restores.
#![forbid(unsafe_code)]
use spud_proto::types::Timestamp;
use spud_store::{DbPath, OpenOptions, open_ro};
use spudd::{
    follow::Start,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions, PollReport},
    live_backup::{
        BackupOptions, FORMAT_VERSION, MANIFEST_FILE, OBJECTS_DIR, backup_live, manifest_bytes, read_manifest,
        restore_snapshot, verify_snapshot,
    },
    runtime::Manager,
};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_800_000_300;
const HOLD: i64 = 21_600;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
/// Distinct synthetic alerts that are never routine.
fn alerts(from: u32, n: u32) -> Vec<String> {
    (from..from + n)
        .map(|i| {
            format!(
                r#"{{"timestamp": {}, "agent": {{"id": "999", "name": "lab-client-01"}}, "rule": {{"id": "900000", "level": 10, "description": "authentication_failures", "groups": []}}, "decoder": {{"name": "shadow-fixture"}}, "full_log": "Simulated authentication failure number {i}.", "location": "fixture"}}"#,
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
    source: PathBuf,
    state: PathBuf,
}
fn setup() -> Setup {
    let dir = private_dir();
    let source = dir.path().join("alerts.json");
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    Setup { source, state, dir }
}
fn options(source: &Path, state: &Path) -> LiveOptions {
    LiveOptions {
        source: source.to_owned(),
        review: None,
        publication: Default::default(),
        state: state.to_owned(),
        start: Start::Beginning,
        hot_seconds: HOLD,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: 3,
        pressure: None,
    }
}
fn open_at(source: &Path, state: &Path, offset: i64) -> Live<'static> {
    Live::open(options(source, state), &SITE, SITE.collector_id(), at(offset)).unwrap()
}
fn drain(live: &mut Live<'_>, offset: i64) -> PollReport {
    let mut total = PollReport::default();
    for _ in 0..4 {
        let r = live.poll(at(offset)).unwrap();
        total.lines += r.lines;
        total.admitted += r.admitted;
        total.duplicates += r.duplicates;
        total.admission_errors += r.admission_errors;
        total.gaps += r.gaps;
        assert!(!r.paused);
    }
    total
}
/// A state with sealed parts, one case waiting in the archive and some hot cases.
fn sealed_state(s: &Setup) -> Live<'static> {
    append(&s.source, &alerts(0, 13));
    let mut live = open_at(&s.source, &s.state, 0);
    assert_eq!(drain(&mut live, 0).admitted, 13);
    live.upkeep(at(1)).unwrap();
    let later = live.upkeep(at(HOLD + 60)).unwrap();
    assert_eq!((later.archived, later.sealed_parts, later.failed_step), (13, 4, None));
    append(&s.source, &alerts(100, 5));
    assert_eq!(drain(&mut live, HOLD + 61).admitted, 5);
    live
}
fn ids(path: &Path, query: &str) -> BTreeSet<String> {
    if !path.exists() {
        return BTreeSet::new();
    }
    let db = open_ro(&DbPath::new(path).unwrap(), &OpenOptions::read_only()).unwrap();
    let mut statement = db.prepare(query).unwrap();
    let out = statement.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect();
    drop(statement);
    db.close().unwrap();
    out
}
/// Every case id in a state or snapshot, counting each place it is stored.
fn case_ids(queue: &Path, archive: &Path, catalog: &Path, parts: &Path) -> (BTreeSet<String>, usize) {
    let mut all = BTreeSet::new();
    let mut places = 0;
    let mut add = |set: BTreeSet<String>| {
        places += set.len();
        all.extend(set);
    };
    add(ids(queue, "SELECT id FROM events"));
    add(ids(archive, "SELECT id FROM events"));
    for part in ids(catalog, "SELECT sha256 FROM segments WHERE phase='sealed'") {
        add(ids(&parts.join(format!("{part}.sqlite")), "SELECT id FROM events"));
    }
    (all, places)
}
fn state_ids(state: &Path) -> (BTreeSet<String>, usize) {
    let segments = state.join("archive-segments");
    case_ids(
        &state.join("shadow-queue.sqlite"),
        &state.join("shadow-archive.sqlite"),
        &segments.join("catalog.sqlite"),
        &segments,
    )
}
fn snapshot_ids(snapshot: &Path) -> (BTreeSet<String>, usize) {
    let objects = snapshot.parent().unwrap().parent().unwrap().join(OBJECTS_DIR);
    case_ids(
        &snapshot.join("shadow-queue.sqlite"),
        &snapshot.join("shadow-archive.sqlite"),
        &snapshot.join("catalog.sqlite"),
        &objects,
    )
}
fn backup_options() -> BackupOptions {
    BackupOptions::new(T0)
}
fn flip_byte(path: &Path, at: u64) {
    let mut bytes = fs::read(path).unwrap();
    let index = usize::try_from(at).unwrap().min(bytes.len() - 1);
    bytes[index] ^= 0x55;
    fs::write(path, bytes).unwrap();
}

#[test]
fn backup_while_admitting_then_verify_restore_and_resume_without_loss_or_duplicates() {
    let s = setup();
    let mut live = sealed_state(&s);
    let out = s.dir.path().join("backup");

    // Alerts keep arriving and are admitted while the backup runs.
    let report = std::thread::scope(|scope| {
        let backup = scope.spawn(|| backup_live(&s.state, &out, &backup_options()));
        for i in 0..30 {
            append(&s.source, &alerts(200 + i, 1));
            live.poll(at(HOLD + 70)).unwrap();
        }
        backup.join().unwrap()
    })
    .unwrap();
    assert_eq!((report.counts.sealed_parts, report.counts.sealed_records, report.counts.cold_waiting), (4, 12, 1));
    assert_eq!(report.parts_copied, 4);
    assert!(report.counts.hot_cases >= 5);
    assert!(!report.snapshot.join(spudd::cold_index::INDEX_FILE).exists());

    let fast = verify_snapshot(&report.snapshot, false).unwrap();
    assert_eq!((fast.parts_present, fast.parts_verified, fast.counts), (4, 0, report.counts));
    let full = verify_snapshot(&report.snapshot, true).unwrap();
    assert_eq!(full.parts_verified, 4);

    // Every case in the snapshot is stored once and is one the manager holds.
    let (snapshot, places) = snapshot_ids(&report.snapshot);
    assert_eq!(places, snapshot.len());
    let c = report.counts;
    assert_eq!(snapshot.len() as u64, c.hot_cases + c.cold_waiting + c.sealed_records);
    let (original, _) = state_ids(&s.state);
    assert!(snapshot.is_subset(&original));

    // The manager finishes reading and stops.
    drain(&mut live, HOLD + 71);
    let (original, original_places) = state_ids(&s.state);
    assert_eq!((original.len(), original_places), (13 + 5 + 30, 48));
    live.close(at(HOLD + 72)).unwrap();

    // Restored: the same cases and the same follow position.
    let restored = s.dir.path().join("shadow-manager-restored");
    let done = restore_snapshot(&report.snapshot, &restored).unwrap();
    assert_eq!((done.parts_restored, done.counts), (4, report.counts));
    assert_eq!(done.follow.len(), 1);
    assert_eq!(fs::metadata(&restored).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(state_ids(&restored).0, snapshot);
    drop(Manager::open_shadow_live(&restored, spud_detect::Config::default()).unwrap());

    // Following the same source resumes at the saved position: what the snapshot missed is
    // admitted, what it already held is a duplicate, nothing is lost.
    let mut resumed = open_at(&s.source, &restored, HOLD + 80);
    let after = drain(&mut resumed, HOLD + 80);
    assert_eq!((after.admission_errors, after.gaps), (0, 0));
    assert_eq!(after.admitted as usize, original.len() - snapshot.len());
    let (now_held, now_places) = state_ids(&restored);
    assert_eq!((now_held, now_places), (original.clone(), original.len()));

    // Every alert read again is already stored.
    let mut everything = alerts(0, 13);
    everything.extend(alerts(100, 5));
    everything.extend(alerts(200, 30));
    append(&s.source, &everything);
    let again = drain(&mut resumed, HOLD + 81);
    assert_eq!((again.admitted, again.duplicates), (0, 48));

    // The restored manager carries on archiving and sealing.
    assert_eq!(resumed.upkeep(at(HOLD + 90)).unwrap().failed_step, None);
    let upkeep = resumed.upkeep(at(2 * HOLD + 200)).unwrap();
    assert_eq!(upkeep.failed_step, None);
    assert!(upkeep.sealed_parts > 0);
    resumed.close(at(2 * HOLD + 201)).unwrap();
    assert_eq!(state_ids(&restored).0, original);
}

#[test]
fn a_second_backup_copies_only_the_new_part() {
    let s = setup();
    let mut live = sealed_state(&s);
    let out = s.dir.path().join("backup");
    let first = backup_live(&s.state, &out, &backup_options()).unwrap();
    assert_eq!((first.parts_copied, first.parts_reused), (4, 0));
    let first_part_bytes = first.bytes_copied;

    // Two more cases fill the waiting part; one new part is sealed.
    append(&s.source, &alerts(300, 2));
    drain(&mut live, HOLD + 100);
    live.upkeep(at(HOLD + 101)).unwrap();
    let sealed = live.upkeep(at(2 * HOLD + 200)).unwrap();
    assert_eq!(sealed.failed_step, None);
    assert!(sealed.sealed_parts >= 1);
    let second = backup_live(&s.state, &out, &BackupOptions::new(T0 + 1)).unwrap();
    assert_eq!(second.parts_reused, 4);
    assert_eq!(second.parts_copied, u64::from(sealed.sealed_parts));
    assert!(second.bytes_copied < first_part_bytes + 1);
    assert_ne!(first.snapshot, second.snapshot);
    for snapshot in [&first.snapshot, &second.snapshot] {
        verify_snapshot(snapshot, true).unwrap();
    }
    assert_eq!(fs::read_dir(out.join(OBJECTS_DIR)).unwrap().count() as u64, 4 + second.parts_copied);
    live.close(at(2 * HOLD + 201)).unwrap();
}

#[test]
fn a_damaged_or_missing_copy_is_detected() {
    let s = setup();
    let live = sealed_state(&s);
    let out = s.dir.path().join("backup");
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    live.close(at(HOLD + 90)).unwrap();
    let snapshot = &report.snapshot;
    let restore_code = |name: &str| {
        restore_snapshot(snapshot, &s.dir.path().join(format!("shadow-manager-{name}"))).unwrap_err().code()
    };

    // A changed byte in a mutable database copy: the fast check finds it.
    let queue = snapshot.join("shadow-queue.sqlite");
    let saved = fs::read(&queue).unwrap();
    flip_byte(&queue, 5000);
    assert_eq!(verify_snapshot(snapshot, false).unwrap_err().code(), "backup_file_mismatch");
    assert_eq!(restore_code("a"), "backup_file_mismatch");
    fs::write(&queue, &saved).unwrap();
    // A truncated database copy.
    fs::write(&queue, &saved[..saved.len() / 2]).unwrap();
    assert_eq!(verify_snapshot(snapshot, false).unwrap_err().code(), "backup_file_mismatch");
    fs::write(&queue, &saved).unwrap();
    // A missing database copy.
    fs::rename(&queue, s.dir.path().join("aside")).unwrap();
    assert_eq!(verify_snapshot(snapshot, false).unwrap_err().code(), "backup_file_mismatch");
    fs::rename(s.dir.path().join("aside"), &queue).unwrap();
    verify_snapshot(snapshot, true).unwrap();

    // A truncated part: the fast check sees the size.
    let objects = out.join(OBJECTS_DIR);
    let part = fs::read_dir(&objects).unwrap().next().unwrap().unwrap().path();
    let saved_part = fs::read(&part).unwrap();
    fs::write(&part, &saved_part[..saved_part.len() - 1024]).unwrap();
    assert_eq!(verify_snapshot(snapshot, false).unwrap_err().code(), "backup_object_size");
    assert_eq!(restore_code("b"), "backup_object_size");
    // A changed byte in a part: the full check and every restore find it.
    fs::write(&part, &saved_part).unwrap();
    flip_byte(&part, 3000);
    verify_snapshot(snapshot, false).unwrap();
    assert_eq!(verify_snapshot(snapshot, true).unwrap_err().code(), "backup_object_integrity");
    assert_eq!(restore_code("c"), "backup_object_integrity");
    // A missing part.
    fs::remove_file(&part).unwrap();
    assert_eq!(verify_snapshot(snapshot, false).unwrap_err().code(), "backup_object_missing");
    // Nothing half-restored was left behind.
    for name in ["a", "b", "c"] {
        assert!(!s.dir.path().join(format!("shadow-manager-{name}")).exists());
    }
    assert!(fs::read_dir(s.dir.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".restore-")));

    // An edited manifest no longer matches its digest.
    fs::write(&part, &saved_part).unwrap();
    let path = snapshot.join(MANIFEST_FILE);
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.replacen("\"hot_cases\":5", "\"hot_cases\":4", 1)).unwrap();
    assert_eq!(verify_snapshot(snapshot, false).unwrap_err().code(), "backup_manifest_digest");
}

#[test]
fn restore_never_writes_over_existing_state() {
    let s = setup();
    let live = sealed_state(&s);
    let out = s.dir.path().join("backup");
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    live.close(at(HOLD + 90)).unwrap();
    // The live state itself, a non-empty directory, a wrong name.
    assert_eq!(restore_snapshot(&report.snapshot, &s.state).unwrap_err().code(), "restore_target_not_empty");
    let busy = s.dir.path().join("shadow-manager-busy");
    fs::create_dir(&busy).unwrap();
    fs::set_permissions(&busy, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(busy.join("keep"), b"x").unwrap();
    assert_eq!(restore_snapshot(&report.snapshot, &busy).unwrap_err().code(), "restore_target_not_empty");
    assert_eq!(fs::read(busy.join("keep")).unwrap(), b"x");
    assert_eq!(
        restore_snapshot(&report.snapshot, &s.dir.path().join("elsewhere")).unwrap_err().code(),
        "shadow_state_name_required"
    );
    // An existing empty private directory is accepted.
    let empty = s.dir.path().join("shadow-manager-empty");
    fs::create_dir(&empty).unwrap();
    fs::set_permissions(&empty, fs::Permissions::from_mode(0o700)).unwrap();
    restore_snapshot(&report.snapshot, &empty).unwrap();
    assert_eq!(state_ids(&empty).0, snapshot_ids(&report.snapshot).0);
    // Backing up into the state directory is refused.
    assert_eq!(
        backup_live(&s.state, &s.state.join("backup"), &backup_options()).unwrap_err().code(),
        "backup_destination_inside_state"
    );
}

#[test]
fn a_snapshot_written_by_another_build_still_restores() {
    let s = setup();
    let live = sealed_state(&s);
    let out = s.dir.path().join("backup");
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    live.close(at(HOLD + 90)).unwrap();
    let path = report.snapshot.join(MANIFEST_FILE);

    let mut manifest = read_manifest(&report.snapshot).unwrap();
    assert_eq!(manifest.format_version, FORMAT_VERSION);
    manifest.written_by = "spudd 0.0.1-older-build".into();
    fs::write(&path, manifest_bytes(&mut manifest).unwrap()).unwrap();
    assert_eq!(verify_snapshot(&report.snapshot, false).unwrap().written_by, "spudd 0.0.1-older-build");
    let restored = s.dir.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &restored).unwrap();
    let mut resumed = open_at(&s.source, &restored, HOLD + 100);
    let again = drain(&mut resumed, HOLD + 100);
    assert_eq!((again.admitted, again.admission_errors), (0, 0));
    resumed.close(at(HOLD + 101)).unwrap();

    // A version this build does not know is named as such, not guessed at.
    let mut future = manifest.clone();
    future.format_version = FORMAT_VERSION + 1;
    fs::write(&path, manifest_bytes(&mut future).unwrap()).unwrap();
    assert_eq!(verify_snapshot(&report.snapshot, false).unwrap_err().code(), "backup_format_version");
}

#[test]
fn a_busy_manager_is_reported_instead_of_waited_on() {
    let s = setup();
    let live = sealed_state(&s);
    live.close(at(HOLD + 90)).unwrap();
    let out = s.dir.path().join("backup");

    // A writer in the middle of a commit: the wait to begin reading is bounded.
    let writer = spud_store::rusqlite::Connection::open(s.state.join("shadow-queue.sqlite")).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let options = BackupOptions { lock_wait: Duration::from_millis(100), ..backup_options() };
    let started = std::time::Instant::now();
    assert_eq!(backup_live(&s.state, &out, &options).unwrap_err().code(), "backup_busy");
    assert!(started.elapsed() < Duration::from_secs(3));
    writer.execute_batch("ROLLBACK").unwrap();
    drop(writer);

    // A consistent read that would be held too long is given up.
    let options = BackupOptions { max_hold: Duration::ZERO, ..backup_options() };
    assert_eq!(backup_live(&s.state, &out, &options).unwrap_err().code(), "backup_busy");
    // No snapshot or staging copy is left, and the next run succeeds.
    assert_eq!(fs::read_dir(out.join("snapshots")).unwrap().count(), 0);
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    verify_snapshot(&report.snapshot, false).unwrap();
}

/// `backup-live` leaves an owner-only marker in the destination after a backup that finished
/// and was checked, for a declared `[[freshness.job]]` to watch. A run that stops writes nothing
/// and leaves an earlier marker as it was. A run that stops says what its copying before the
/// hold did (ops review F4, F8).
#[test]
fn a_finished_backup_leaves_a_marker_and_a_stopped_one_says_what_its_pre_copy_did() {
    use spudd::live_backup::{LAST_BACKUP_FILE, backup_live_attempt, read_last_backup};
    let s = setup();
    let live = sealed_state(&s);
    live.close(at(HOLD + 90)).unwrap();
    let out = s.dir.path().join("backup");
    let marker = out.join(LAST_BACKUP_FILE);

    // Stopped in the hold: no marker; the failure line carries the pre-copy numbers.
    let options = BackupOptions { max_hold: Duration::ZERO, ..backup_options() };
    let stopped = backup_live_attempt(&s.state, &out, &options).unwrap_err();
    assert_eq!(stopped.error.code(), "backup_busy");
    let line = serde_json::to_value(stopped.detail()).unwrap();
    assert_eq!(line["phase"], "hold", "{line}");
    assert_eq!(line["pre_copy_rounds"], 1, "{line}");
    assert_eq!(line["pre_copy_restarts"], 0, "{line}");
    assert!(line["pre_copy_ms"].is_u64() && line["pre_copy_parts"]["shadow-queue.sqlite"].is_u64(), "{line}");
    assert_eq!(line["copied_in_hold"], serde_json::json!([]), "{line}");
    // Without the pre-copy the line says so: no rounds.
    let options = BackupOptions { max_hold: Duration::ZERO, pre_copy: false, ..backup_options() };
    let line = serde_json::to_value(backup_live_attempt(&s.state, &out, &options).unwrap_err().detail()).unwrap();
    assert_eq!((line["phase"].as_str(), line["pre_copy_rounds"].as_u64()), (Some("hold"), Some(0)), "{line}");
    assert!(!marker.exists(), "nothing is written on failure");

    // A finished backup writes it: owner-only, naming the snapshot, its time and numbers.
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    let meta = fs::symlink_metadata(&marker).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let last = read_last_backup(&out).expect("the marker reads back");
    assert_eq!(Some(last.snapshot.as_str()), report.snapshot.file_name().and_then(|n| n.to_str()));
    assert_eq!(last.created, T0);
    assert_eq!(last.counts, read_manifest(&report.snapshot).unwrap().counts);
    assert_eq!((last.parts_copied, last.hold_ms), (report.parts_copied, report.hold_ms));
    // No temporary file is left beside it.
    let names: Vec<String> =
        fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().all(|n| !n.starts_with('.')), "{names:?}");

    // A later failure leaves it exactly as it was.
    let before = fs::read(&marker).unwrap();
    let options = BackupOptions { max_hold: Duration::ZERO, now: T0 + 5, ..backup_options() };
    assert!(backup_live(&s.state, &out, &options).is_err());
    assert_eq!(fs::read(&marker).unwrap(), before);
    // The next finished one refreshes it.
    let again = backup_live(&s.state, &out, &BackupOptions::new(T0 + 10)).unwrap();
    let last = read_last_backup(&out).unwrap();
    assert_eq!(Some(last.snapshot.as_str()), again.snapshot.file_name().and_then(|n| n.to_str()));
    assert_eq!(last.created, T0 + 10);
}

#[test]
fn applied_console_settings_survive_full_verification_and_restore() {
    use spudd::console_changes::{OVERLAY_FILE, OVERLAY_SCHEMA, Overlay, read_overlay};
    let s = setup();
    let _live = sealed_state(&s);
    let out = s.dir.path().join("backup");
    let settings = Overlay {
        schema: OVERLAY_SCHEMA.to_owned(),
        seq: 8,
        daily_digest_hour: Some(17),
        review_max_per_hour: Some(3),
        front_max_per_hour: Some(7),
        ..Overlay::default()
    };
    let path = s.state.join(OVERLAY_FILE);
    spud_store::fs::create_private_file_excl(&path).unwrap();
    spud_store::fs::write_private_file_atomic(&path, &serde_json::to_vec(&settings).unwrap()).unwrap();
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    verify_snapshot(&report.snapshot, true).unwrap();
    let restored = s.dir.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &restored).unwrap();
    assert_eq!(read_overlay(&restored).unwrap(), Some(settings));
}

/// B1 (2026-12-09): a restore into the destination's `snapshots` or `objects` folder, named
/// directly or through a link, is refused before anything is written, and the snapshot it came
/// from still passes every check. Before, such a restore succeeded and left a folder inside the
/// snapshot, which every later check refused (`backup_unexpected_file`): the very copy a rollback
/// would rely on. The destination's top folder stays allowed (the upgrade rehearsal restores there).
#[test]
fn a_restore_into_the_backup_destination_s_snapshots_or_objects_is_refused() {
    let s = setup();
    let live = sealed_state(&s);
    let out = s.dir.path().join("backup");
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    live.close(at(HOLD + 90)).unwrap();
    let snapshots = report.snapshot.parent().unwrap().to_owned();
    let alias = s.dir.path().join("backup-alias");
    std::os::unix::fs::symlink(&out, &alias).unwrap();
    let alias_snapshot = alias.join("snapshots").join(report.snapshot.file_name().unwrap());
    let inside = [
        report.snapshot.join("shadow-manager-inside"),
        snapshots.join("shadow-manager-beside"),
        out.join(OBJECTS_DIR).join("shadow-manager-objects"),
        alias_snapshot.join("shadow-manager-linked"),
    ];
    for target in &inside {
        assert_eq!(restore_snapshot(&report.snapshot, target).unwrap_err().code(), "restore_target_inside_backup", "{target:?}");
        assert!(!target.exists());
    }
    // Reached through the link, the snapshot itself is still one to restore from.
    assert_eq!(restore_snapshot(&alias_snapshot, &alias_snapshot.join("shadow-manager-x")).unwrap_err().code(), "restore_target_inside_backup");
    verify_snapshot(&report.snapshot, true).unwrap();
    assert!(fs::read_dir(&snapshots).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".restore-")));
    // The destination's top folder, as the upgrade rehearsal uses it.
    let top = out.join("shadow-manager-rehearsal");
    restore_snapshot(&report.snapshot, &top).unwrap();
    assert_eq!(state_ids(&top).0, snapshot_ids(&report.snapshot).0);
    verify_snapshot(&report.snapshot, true).unwrap();
}

/// B2 (2026-12-09): a destination whose parent is a link into the live state is inside the state,
/// though its spelling is not. Refused before anything is created. Before, the destination folder
/// (its lock, `objects` and `snapshots`) was created inside the live state before any copy, and
/// in this fixture the run then stopped with an unrelated `sqlite_error`.
#[test]
fn a_destination_reaching_into_the_state_through_a_link_is_refused() {
    let s = setup();
    let live = sealed_state(&s);
    live.close(at(HOLD + 90)).unwrap();
    let before: BTreeSet<_> = fs::read_dir(&s.state).unwrap().map(|e| e.unwrap().file_name()).collect();
    let alias = s.dir.path().join("state-alias");
    std::os::unix::fs::symlink(&s.state, &alias).unwrap();
    assert_eq!(
        backup_live(&s.state, &alias.join("backup"), &backup_options()).unwrap_err().code(),
        "backup_destination_inside_state"
    );
    let after: BTreeSet<_> = fs::read_dir(&s.state).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(before, after, "nothing was created in the live state");
    // The other way round: a state that really lies inside the destination, named through a link.
    let outer = s.dir.path().join("outer");
    fs::create_dir(&outer).unwrap();
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o700)).unwrap();
    let inner = outer.join("shadow-manager-inner");
    fs::create_dir(&inner).unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
    let source = s.dir.path().join("inner-alerts.json");
    append(&source, &alerts(500, 1));
    let mut nested = open_at(&source, &inner, 0);
    drain(&mut nested, 0);
    nested.close(at(1)).unwrap();
    let outer_alias = s.dir.path().join("outer-alias");
    std::os::unix::fs::symlink(&outer, &outer_alias).unwrap();
    let before: BTreeSet<_> = fs::read_dir(&outer).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(
        backup_live(&outer_alias.join("shadow-manager-inner"), &outer, &backup_options()).unwrap_err().code(),
        "backup_destination_inside_state"
    );
    let after: BTreeSet<_> = fs::read_dir(&outer).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(before, after, "nothing was created around the nested state");
    // A plain destination beside the state still works.
    backup_live(&s.state, &s.dir.path().join("backup"), &backup_options()).unwrap();
}

/// B3 (2026-12-09): a restore copies the sealed parts the restored, checked catalog names, never
/// the snapshot's catalog read again. Here the snapshot's catalog loses its rows after it was
/// copied (the pause point is this snapshot's own): every part is still restored. Before, the
/// restore read the changed file, copied no part and reported success with a catalog naming parts
/// the restored state did not hold.
#[test]
fn a_restore_copies_the_parts_its_checked_catalog_names() {
    let s = setup();
    let live = sealed_state(&s);
    let out = s.dir.path().join("backup");
    let report = backup_live(&s.state, &out, &backup_options()).unwrap();
    live.close(at(HOLD + 90)).unwrap();
    let expected = snapshot_ids(&report.snapshot);
    let catalog = report.snapshot.join("catalog.sqlite");
    let point = format!("restore-parts:{}", report.snapshot.file_name().unwrap().to_str().unwrap());
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = fired.clone();
    spudd::live_backup::set_race_hook(Some(std::sync::Arc::new(move |name: &str| {
        if name == point && !seen.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let db = spud_store::rusqlite::Connection::open(&catalog).unwrap();
            db.execute("DELETE FROM segments", []).unwrap();
        }
    })));
    let restored = s.dir.path().join("shadow-manager-restored");
    let done = restore_snapshot(&report.snapshot, &restored);
    spudd::live_backup::set_race_hook(None);
    let done = done.unwrap();
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst), "the pause point was reached");
    let rows = ids(&restored.join("archive-segments").join("catalog.sqlite"), "SELECT sha256 FROM segments");
    assert_eq!(rows.len(), 4);
    assert_eq!(done.parts_restored, 4);
    for sha in &rows {
        assert!(restored.join("archive-segments").join(format!("{sha}.sqlite")).is_file(), "{sha}");
    }
    assert_eq!(state_ids(&restored), expected);
}

/// Set the mode of every file in a snapshot and its object store (and of the two directories,
/// with the owner's search bit), as a read-only mount would present them.
fn set_modes(snapshot: &Path, objects: &Path, file: u32, dir: u32) {
    for parent in [snapshot, objects] {
        // Writable first, so a file mode can change whichever way the directory is going.
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
        for entry in fs::read_dir(parent).unwrap() {
            fs::set_permissions(entry.unwrap().path(), fs::Permissions::from_mode(file)).unwrap();
        }
        fs::set_permissions(parent, fs::Permissions::from_mode(dir)).unwrap();
    }
}
/// Every file in a snapshot and its object store, with its bytes.
fn contents(snapshot: &Path, objects: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    [snapshot, objects]
        .into_iter()
        .flat_map(|parent| fs::read_dir(parent).unwrap())
        .map(|entry| entry.unwrap().path())
        .map(|path| (path.clone(), fs::read(path).unwrap()))
        .collect()
}
/// Change a copied database and write the manifest again to match it, so that only the checks
/// of what the copies hold can find the change. Leaves every copy read-only.
fn tamper(snapshot: &Path, objects: &Path, name: &str, sql: &str) {
    set_modes(snapshot, objects, 0o600, 0o700);
    let path = snapshot.join(name);
    let db = spud_store::rusqlite::Connection::open(&path).unwrap();
    assert_eq!(db.execute(sql, []).unwrap(), 1, "{sql}");
    db.close().unwrap();
    let mut manifest = read_manifest(snapshot).unwrap();
    let fact = manifest.files.get_mut(name).unwrap();
    let bytes = fs::read(&path).unwrap();
    fact.size = bytes.len() as u64;
    fact.sha256 = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    fs::write(snapshot.join(MANIFEST_FILE), manifest_bytes(&mut manifest).unwrap()).unwrap();
    set_modes(snapshot, objects, 0o400, 0o500);
}

/// Wave 15F (2026-12-10): the full check opens every copy read-only, so it works on a read-only
/// mount or `0400` files and leaves them as they were, and it still finds a case stored twice and
/// a prepared part holding a case that is not waiting. Before, it attached each copy to a
/// writable connection, which the store refuses for a copy it could only read.
#[test]
fn a_read_only_snapshot_verifies_in_full_and_a_case_in_two_places_is_still_found() {
    let s = setup();
    let live = sealed_state(&s);
    let state = s.state.clone();
    let refused = |run: i64, edits: &dyn Fn(&Path, &Path), code: &str| {
        // A destination each: one change never reaches another's copies.
        let out = s.dir.path().join(format!("backup-{run}"));
        let snapshot = backup_live(&state, &out, &BackupOptions::new(T0 + run)).unwrap().snapshot;
        let objects = out.join(OBJECTS_DIR);
        set_modes(&snapshot, &objects, 0o400, 0o500);
        let before = contents(&snapshot, &objects);
        let report = verify_snapshot(&snapshot, true).unwrap();
        assert_eq!((report.counts.hot_cases, report.counts.cold_waiting, report.parts_verified), (5, 1, 4));
        assert_eq!(contents(&snapshot, &objects), before, "the check changed the copies");

        edits(&snapshot, &objects);
        // Only the full check compares the copies with the sealed parts.
        verify_snapshot(&snapshot, false).unwrap();
        let before = contents(&snapshot, &objects);
        assert_eq!(verify_snapshot(&snapshot, true).unwrap_err().code(), code);
        assert_eq!(contents(&snapshot, &objects), before, "the check changed the copies");
        set_modes(&snapshot, &objects, 0o600, 0o700);
        (snapshot, objects)
    };
    let parts = |snapshot: &Path| ids(&snapshot.join("catalog.sqlite"), "SELECT sha256 FROM segments");
    let part_ids = |snapshot: &Path, objects: &Path| {
        let part = parts(snapshot).pop_first().unwrap();
        ids(&objects.join(format!("{part}.sqlite")), "SELECT id FROM events")
    };

    // A hot case that is also in a sealed part.
    refused(
        0,
        &|snapshot, objects| {
            let sealed = part_ids(snapshot, objects).pop_first().unwrap();
            let sql = format!("UPDATE events SET id='{sealed}' WHERE id=(SELECT min(id) FROM events)");
            tamper(snapshot, objects, "shadow-queue.sqlite", &sql);
        },
        "backup_case_duplicate",
    );
    // A case waiting in the archive that is also in a sealed part.
    refused(
        1,
        &|snapshot, objects| {
            let sealed = part_ids(snapshot, objects).pop_first().unwrap();
            tamper(snapshot, objects, "shadow-archive.sqlite", &format!("UPDATE events SET id='{sealed}'"));
            tamper(snapshot, objects, "shadow-queue.sqlite", &format!("UPDATE archived_events SET id='{sealed}'"));
        },
        "backup_case_duplicate",
    );
    // A prepared part whose cases are not waiting in the archive.
    let (snapshot, objects) = refused(
        2,
        &|snapshot, objects| {
            let part = parts(snapshot).pop_first().unwrap();
            let held = part_ids(snapshot, objects).len() as u64;
            let bytes = fs::metadata(objects.join(format!("{part}.sqlite"))).unwrap().len();
            set_modes(snapshot, objects, 0o600, 0o700);
            let mut manifest = read_manifest(snapshot).unwrap();
            manifest.counts.sealed_parts -= 1;
            manifest.counts.sealed_records -= held;
            manifest.counts.sealed_bytes -= bytes;
            manifest.counts.prepared_parts += 1;
            fs::write(snapshot.join(MANIFEST_FILE), manifest_bytes(&mut manifest).unwrap()).unwrap();
            let sql = format!("UPDATE segments SET phase='prepared',sealed=NULL WHERE sha256='{part}'");
            tamper(snapshot, objects, "catalog.sqlite", &sql);
        },
        "backup_inconsistent",
    );
    // With its cases waiting in the archive, the same prepared part passes.
    for id in part_ids(&snapshot, &objects) {
        let part = objects.join(format!("{}.sqlite", parts(&snapshot).pop_first().unwrap()));
        let digest = ids(&part, &format!("SELECT body_digest FROM events WHERE id='{id}'")).pop_first().unwrap();
        let sql = format!(
            "INSERT INTO events SELECT '{id}',body,'{digest}',state,attempts,result,created,updated,archived,\
             notification,delivery_attempts,record_digest FROM events LIMIT 1"
        );
        tamper(&snapshot, &objects, "shadow-archive.sqlite", &sql);
        let sql = format!("INSERT INTO archived_events(id,body_digest,archived) VALUES('{id}','{digest}',0)");
        tamper(&snapshot, &objects, "shadow-queue.sqlite", &sql);
        set_modes(&snapshot, &objects, 0o600, 0o700);
        let mut manifest = read_manifest(&snapshot).unwrap();
        manifest.counts.cold_waiting += 1;
        manifest.counts.archived_markers += 1;
        fs::write(snapshot.join(MANIFEST_FILE), manifest_bytes(&mut manifest).unwrap()).unwrap();
    }
    set_modes(&snapshot, &objects, 0o400, 0o500);
    let report = verify_snapshot(&snapshot, true).unwrap();
    assert_eq!((report.counts.prepared_parts, report.parts_verified), (1, 4));
    set_modes(&snapshot, &objects, 0o600, 0o700);
    live.close(at(HOLD + 90)).unwrap();
}
