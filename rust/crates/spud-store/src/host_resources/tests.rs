use super::*;
use crate::fs::{self as private, ModeRule};
use spud_proto::host_resources::{ProgramHostResources, ResourcePreset, SensorHostBudget};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join(HOST_RESOURCES_FILENAME);
    (dir, path)
}

fn example() -> HostResourcesConfig {
    let mut plan = HostResourcesConfig {
        program_host: ProgramHostResources::from_preset(ResourcePreset::Balanced),
        ..Default::default()
    };
    plan.set_sensor_budget("sample".into(), SensorHostBudget { worker_threads: 3, ..Default::default() }).unwrap();
    plan
}

fn read_bytes(path: &Path) -> Vec<u8> {
    private::read_private_file_bounded(path, MAX_HOST_RESOURCES_FILE_BYTES as u64, ModeRule::ExactlyOwnerRw).unwrap()
}

fn rejected(path: &Path) {
    assert!(load_host_resources(path).is_err());
    assert!(load_host_resources_or_default(path).is_err());
    assert!(save_host_resources(path, &HostResourcesConfig::default()).is_err());
}

#[test]
fn writer_lock_survives_replacement_without_creating_a_lock_file() {
    let (dir, path) = fixture();
    let guard = lock_host_resources(&path).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    save_host_resources(&path, &example()).unwrap();
    assert!(matches!(lock_host_resources(&path), Err(StoreError::Busy)));
    assert_eq!(load_host_resources(&path).unwrap(), Some(example()));
    drop(guard);
    let _guard = lock_host_resources(&path).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn writer_lock_drop_unlocks_even_with_duplicate_fd() {
    let (_dir, path) = fixture();
    let guard = lock_host_resources(&path).unwrap();
    assert!(matches!(lock_host_resources(&path), Err(StoreError::Busy)));
    // Duplicate FD shares the same open file description, matching a pre-exec forked child.
    let inherited = guard.0.try_clone().unwrap();
    drop(guard);
    // Explicit `flock(LOCK_UN)` in `Drop` releases the lock even before `inherited` closes.
    let again = lock_host_resources(&path).unwrap();
    drop(again);
    drop(inherited);
}

/// L1: the writer lock is taken only in a private directory, as a read is: a folder others can
/// read or write in is refused before its lock is taken, and nothing is created in it.
#[test]
fn writer_lock_is_refused_in_a_directory_that_is_not_private() {
    for mode in [0o755, 0o770, 0o777] {
        let (dir, _) = fixture();
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(mode)).unwrap();
        let path = open.join(HOST_RESOURCES_FILENAME);
        let refused = lock_host_resources(&path).unwrap_err();
        assert!(!matches!(refused, StoreError::Busy | StoreError::Missing), "{mode:o}: {refused:?}");
        assert!(matches!(load_host_resources(&path), Err(ref e) if std::mem::discriminant(e) == std::mem::discriminant(&refused)), "{mode:o}: the read is refused the same way");
        assert_eq!(fs::read_dir(&open).unwrap().count(), 0, "{mode:o}");
    }
    // A private one still takes it.
    let (_dir, path) = fixture();
    assert!(lock_host_resources(&path).is_ok());
}

#[test]
fn empty_path_is_invalid_before_any_directory_lookup() {
    assert!(matches!(PinnedPrivateFile::at(Path::new("")), Err(StoreError::InvalidPath)));
    assert!(matches!(load_host_resources(Path::new("")), Err(StoreError::InvalidPath)));
}

#[test]
fn only_missing_files_select_defaults_and_reads_create_nothing() {
    let (dir, path) = fixture();
    assert_eq!(HOST_RESOURCES_FILENAME, "host-resources.json");
    assert_eq!(load_host_resources(&path).unwrap(), None);
    assert_eq!(load_host_resources_or_default(&path).unwrap(), HostResourcesConfig::default());
    let missing_parent = dir.path().join("missing").join(HOST_RESOURCES_FILENAME);
    assert_eq!(load_host_resources(&missing_parent).unwrap(), None);
    assert!(save_host_resources(&missing_parent, &example()).is_err());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn atomic_replacement_is_private_canonical_and_preserves_open_readers() {
    let (dir, path) = fixture();
    let old = HostResourcesConfig::default();
    save_host_resources(&path, &old).unwrap();
    let before = fs::symlink_metadata(&path).unwrap();
    assert_eq!(private::perm_bits(&before), 0o600);
    assert_eq!(read_bytes(&path), old.to_canonical_json().unwrap());
    let mut reader = private::open_regular_reader(&path).unwrap();
    let new = example();
    save_host_resources(&path, &new).unwrap();
    let after = fs::symlink_metadata(&path).unwrap();
    assert_ne!(before.ino(), after.ino());
    assert_eq!(private::perm_bits(&after), 0o600);
    let mut previous = Vec::new();
    reader.read_to_end(&mut previous).unwrap();
    assert_eq!(previous, old.to_canonical_json().unwrap());
    assert_eq!(read_bytes(&path), new.to_canonical_json().unwrap());
    assert_eq!(load_host_resources(&path).unwrap(), Some(new.clone()));
    assert_eq!(load_host_resources_or_default(&path).unwrap(), new);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn rejected_plans_and_create_collisions_keep_previous_bytes() {
    let (dir, path) = fixture();
    let old = example();
    save_host_resources(&path, &old).unwrap();
    let mut invalid = old.clone();
    invalid.sensor_defaults.ram_ceiling_mb = 31;
    for destination in [path.as_path(), Path::new("/")] {
        assert_eq!(save_host_resources(destination, &invalid).unwrap_err().code(), "sensor_ram_ceiling_mb");
    }
    assert_eq!(read_bytes(&path), old.to_canonical_json().unwrap());
    let collision = dir.path().join(format!(".{HOST_RESOURCES_FILENAME}.tmp-{}-37", std::process::id()));
    private::write_private_file_atomic(&collision, b"preserve").unwrap();
    crate::concurrency_tests::ATOMIC_TEMP_SUFFIX.with(|next| next.set(Some(37)));
    let err = save_host_resources(&path, &HostResourcesConfig::default()).unwrap_err();
    assert!(matches!(err, StoreError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists));
    assert_eq!(read_bytes(&collision), b"preserve");
    assert_eq!(read_bytes(&path), old.to_canonical_json().unwrap());
}

#[test]
fn io_failure_never_falls_back_or_leaves_a_partial_write() {
    let (dir, path) = fixture();
    let old = example();
    save_host_resources(&path, &old).unwrap();
    crate::concurrency_tests::FAIL_RAW.with(|fail| fail.set(true));
    assert!(matches!(load_host_resources_or_default(&path), Err(StoreError::Io(_))));
    crate::concurrency_tests::FAIL_RAW.with(|fail| fail.set(true));
    assert!(matches!(save_host_resources(&path, &HostResourcesConfig::default()), Err(StoreError::Io(_))));
    assert_eq!(read_bytes(&path), old.to_canonical_json().unwrap());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn corrupt_duplicate_or_oversized_never_falls_back() {
    let (_dir, path) = fixture();
    assert_eq!(MAX_HOST_RESOURCES_FILE_BYTES, 128 * 1024);
    let plan = example();
    let text = spud_proto::canonical(&plan).unwrap();
    for bad in [
        String::new(),
        "{".to_owned(),
        format!("{text} trailing"),
        text.replace(r#""schema_version":1"#, r#""schema_version":2"#),
        text.replace(r#""schema_version":1"#, r#""schema_version":1,"schema_version":1"#),
        text.replace(r#""sample""#, r#""forbidden label""#),
    ] {
        private::write_private_file_atomic(&path, bad.as_bytes()).unwrap();
        assert!(matches!(load_host_resources(&path), Err(StoreError::HostResources(_))));
        let err = load_host_resources_or_default(&path).unwrap_err();
        assert!(!err.to_string().contains("forbidden label"));
        assert_eq!(read_bytes(&path), bad.as_bytes());
    }
    let mut bytes = plan.to_canonical_json().unwrap();
    bytes.resize(128 * 1024, b' ');
    private::write_private_file_atomic(&path, &bytes).unwrap();
    assert_eq!(load_host_resources(&path).unwrap(), Some(plan));
    bytes.push(b' ');
    private::write_private_file_atomic(&path, &bytes).unwrap();
    assert!(matches!(load_host_resources(&path), Err(StoreError::TooLarge)));
    assert!(matches!(load_host_resources_or_default(&path), Err(StoreError::TooLarge)));
}

#[test]
fn owner_read_only_is_sufficient_but_wide_permissions_fail_closed() {
    let (dir, path) = fixture();
    let plan = example();
    save_host_resources(&path, &plan).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(load_host_resources(&path).unwrap(), Some(plan.clone()));
    assert_eq!(private::perm_bits(&fs::symlink_metadata(&path).unwrap()), 0o400);
    for mode in [0o000, 0o200, 0o640, 0o604, 0o666, 0o4600] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        rejected(&path);
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    for mode in [0o750, 0o755, 0o770, 0o702] {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        rejected(&path);
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(load_host_resources_or_default(&path).unwrap(), plan);
}

#[test]
fn links_and_nonregular_targets_are_refused() {
    let (dir, path) = fixture();
    let original = dir.path().join("original");
    let plan = example();
    save_host_resources(&original, &plan).unwrap();
    symlink(&original, &path).unwrap();
    rejected(&path);
    assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_eq!(load_host_resources_or_default(&original).unwrap(), plan);
    fs::remove_file(&path).unwrap();
    symlink(dir.path().join("absent"), &path).unwrap();
    rejected(&path);
    fs::remove_file(&path).unwrap();
    fs::hard_link(&original, &path).unwrap();
    rejected(&path);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    rejected(&path);
    assert_eq!(load_host_resources_or_default(&original).unwrap(), plan);
}

#[test]
fn symlinks_in_the_parent_or_any_ancestor_are_refused() {
    let (dir, path) = fixture();
    let original = dir.path().join("actual");
    private::ensure_private_dir(&original).unwrap();
    let nested = original.join(HOST_RESOURCES_FILENAME);
    save_host_resources(&nested, &example()).unwrap();
    let alias = dir.path().join("alias");
    symlink(&original, &alias).unwrap();
    rejected(&alias.join(HOST_RESOURCES_FILENAME));
    let ancestor = dir.path().join("ancestor");
    symlink(dir.path(), &ancestor).unwrap();
    rejected(&ancestor.join("actual").join(HOST_RESOURCES_FILENAME));
    symlink(dir.path().join("absent"), &path).unwrap();
    rejected(&path.join(HOST_RESOURCES_FILENAME));
    rejected(&dir.path().join("actual/../actual").join(HOST_RESOURCES_FILENAME));
    assert_eq!(load_host_resources_or_default(&nested).unwrap(), example());
}

#[test]
fn moving_the_checked_directory_cannot_redirect_a_read_or_replacement() {
    let (dir, _) = fixture();
    let first = dir.path().join("first");
    let moved = dir.path().join("moved");
    let other = dir.path().join("other");
    private::ensure_private_dir(&first).unwrap();
    private::ensure_private_dir(&other).unwrap();
    let path = first.join(HOST_RESOURCES_FILENAME);
    let alternate = other.join(HOST_RESOURCES_FILENAME);
    let prior = HostResourcesConfig::default();
    save_host_resources(&path, &prior).unwrap();
    save_host_resources(&alternate, &example()).unwrap();
    let pinned = PinnedPrivateFile::at(&path).unwrap();
    fs::rename(&first, &moved).unwrap();
    symlink(&other, &first).unwrap();
    assert_eq!(pinned.read_bounded(2048).unwrap(), prior.to_canonical_json().unwrap());
    let mut updated = prior;
    updated.sensor_defaults.worker_threads = 7;
    pinned.write_atomic(&updated.to_canonical_json().unwrap()).unwrap();
    assert_eq!(load_host_resources_or_default(&moved.join(HOST_RESOURCES_FILENAME)).unwrap(), updated);
    assert_eq!(load_host_resources_or_default(&alternate).unwrap(), example());
}

#[test]
fn sqlite_reservations_are_preserved_for_both_directions() {
    let (_dir, path) = fixture();
    let db_path = crate::DbPath::new(&path).unwrap();
    let db = crate::open_rw(&db_path, &crate::OpenOptions::python_shared()).unwrap();
    db.execute_batch("CREATE TABLE fixture(x); BEGIN IMMEDIATE; INSERT INTO fixture VALUES(1)").unwrap();
    assert!(matches!(load_host_resources(&path), Err(StoreError::OpenDbInode)));
    for destination in [&path, &db_path.companion("-journal"), &db_path.companion("-wal")] {
        assert!(matches!(save_host_resources(destination, &example()), Err(StoreError::OpenDbInode)));
    }
    db.execute_batch("COMMIT").unwrap();
    assert_eq!(db.query_row("SELECT x FROM fixture", [], |row| row.get::<_, i64>(0)).unwrap(), 1);
}
