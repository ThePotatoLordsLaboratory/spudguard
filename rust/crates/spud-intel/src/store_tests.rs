//! Snapshot persistence: atomic selection, crash safety, offline restart.

use crate::engine::{FeedState, IntelEngine, OfferOutcome};
use crate::engine_tests::{DAY, NOW0, engine};
use crate::manifest::fixtures::{admission, manifest, manifest_bytes};
use crate::manifest::{FeedAdmission, FeedSchema};
use crate::store::SnapshotStore;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn adm() -> Vec<FeedAdmission> {
    vec![admission("ips", FeedSchema::IpListV1)]
}

fn persist(store: &SnapshotStore, e: &mut IntelEngine, body: &str, published: i64, now: i64) -> crate::Result<OfferOutcome> {
    let recs = body.lines().count() as u64;
    let m = manifest("ips", FeedSchema::IpListV1, body.as_bytes(), recs, published);
    store.offer_and_persist(e, "ips", &manifest_bytes(&m), body.as_bytes(), now)
}

fn feed_dir(root: &Path) -> PathBuf {
    root.join("store").join("ips")
}

fn matches(e: &IntelEngine, addr: &str, now: i64) -> usize {
    use crate::context::{AddrRole, IntelLookup, Observation};
    e.match_ip(&Observation::new(AddrRole::Source, addr.parse().unwrap(), 1, 1, "t", None).unwrap(), now).len()
}

#[test]
fn test_persist_then_offline_restart_restores_last_good() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    assert_eq!(persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap(), OfferOutcome::Installed { generation: 1, records: 1 });
    persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 + 10, NOW0 + 10).unwrap();
    for f in std::fs::read_dir(feed_dir(tmp.path())).unwrap().flatten() {
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600, "{:?}", f.file_name());
    }
    // A fresh process: new engine, same directory.
    let mut e2 = engine(adm());
    let reports = SnapshotStore::open(&tmp.path().join("store")).unwrap().restore_all(&mut e2, NOW0 + 20);
    assert_eq!((reports[0].restored, reports[0].fell_back, reports[0].errors.len()), (Some(2), false, 0));
    assert_eq!(matches(&e2, "9.9.9.9", NOW0 + 20), 1);
    assert_eq!(matches(&e2, "8.8.4.4", NOW0 + 20), 0);
    assert!(e2.status(NOW0 + 20)[0].has_previous);
    // The restored previous generation can be selected.
    assert_eq!(e2.select_previous("ips").unwrap(), 1);
    assert_eq!(matches(&e2, "8.8.4.4", NOW0 + 20), 1);
}

#[test]
fn test_old_snapshot_survives_restart_but_is_reported_stale_or_expired() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    let mut e2 = engine(adm());
    let later = NOW0 + DAY + 5;
    store.restore_all(&mut e2, later);
    assert_eq!(e2.status(later)[0].state, FeedState::Stale);
    assert_eq!(matches(&e2, "8.8.4.4", later), 1);
    let mut e3 = engine(adm());
    let much_later = NOW0 + 30 * DAY;
    store.restore_all(&mut e3, much_later);
    assert_eq!(e3.status(much_later)[0].state, FeedState::Expired, "kept for provenance, not dropped");
    assert_eq!(matches(&e3, "8.8.4.4", much_later), 0);
}

/// BN-09 acceptance: atomic-update crash.
#[test]
fn test_crash_before_selection_leaves_old_generation_in_force() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    // Simulate a crash after the new generation's files were written but before CURRENT moved.
    let body = "9.9.9.0/24 ; b\n";
    let m = manifest("ips", FeedSchema::IpListV1, body.as_bytes(), 1, NOW0 + 10);
    let dir = feed_dir(tmp.path());
    std::fs::write(dir.join("gen-0000000002.data"), body).unwrap();
    std::fs::write(dir.join("gen-0000000002.manifest"), manifest_bytes(&m)).unwrap();
    // Even a torn data file without its manifest is ignored.
    std::fs::write(dir.join("gen-0000000003.data"), "garbage").unwrap();
    let mut e2 = engine(adm());
    let rep = &store.restore_all(&mut e2, NOW0 + 20)[0];
    assert_eq!((rep.restored, rep.fell_back), (Some(1), false));
    assert_eq!(matches(&e2, "8.8.4.4", NOW0 + 20), 1);
    assert_eq!(matches(&e2, "9.9.9.9", NOW0 + 20), 0);
}

#[test]
fn test_corrupt_or_tampered_current_falls_back_to_previous() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 + 10, NOW0 + 10).unwrap();
    // Same-length tamper: the digest check catches it.
    let data = feed_dir(tmp.path()).join("gen-0000000002.data");
    let mut perms = std::fs::metadata(&data).unwrap().permissions();
    perms.set_mode(0o600);
    std::fs::write(&data, "7.7.7.0/24 ; x\n").unwrap();
    std::fs::set_permissions(&data, perms).unwrap();
    let mut e2 = engine(adm());
    let rep = &store.restore_all(&mut e2, NOW0 + 20)[0];
    assert_eq!((rep.restored, rep.fell_back), (Some(1), true));
    assert_eq!(rep.errors, vec!["digest_mismatch"]);
    assert_eq!(matches(&e2, "8.8.4.4", NOW0 + 20), 1);
    assert_eq!(matches(&e2, "7.7.7.7", NOW0 + 20), 0, "tampered body is never trusted");
}

#[test]
fn test_unusable_store_reports_and_leaves_feed_missing() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    // Nothing persisted yet: benign.
    let rep = &store.restore_all(&mut e, NOW0)[0];
    assert_eq!((rep.restored, rep.errors.len()), (None, 0));
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    let dir = feed_dir(tmp.path());
    // Malformed pointer.
    for bad in ["", "current=0\nprevious=0\n", "current=1\n", "current=x\nprevious=0\n", "current=1\nprevious=0\nextra\n", "current=1\nprevious=0"] {
        let p = dir.join("CURRENT");
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, bad).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut fresh = engine(adm());
        let rep = &store.restore_all(&mut fresh, NOW0)[0];
        assert_eq!((rep.restored, rep.errors.clone()), (None, vec!["snapshot_pointer"]), "{bad:?}");
        assert_eq!(fresh.status(NOW0)[0].state, FeedState::Missing);
    }
    // World-readable pointer file is refused by the private-file rules.
    let p = dir.join("CURRENT");
    std::fs::remove_file(&p).unwrap();
    std::fs::write(&p, "current=1\nprevious=0\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut fresh = engine(adm());
    assert_eq!(store.restore_all(&mut fresh, NOW0)[0].errors, vec!["file_permissions"]);
    // A symlinked generation file is refused.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let data = dir.join("gen-0000000001.data");
    let real = dir.join("real.data");
    std::fs::rename(&data, &real).unwrap();
    std::os::unix::fs::symlink(&real, &data).unwrap();
    let mut fresh = engine(adm());
    let rep = &store.restore_all(&mut fresh, NOW0)[0];
    assert_eq!((rep.restored, rep.errors.len()), (None, 1));
}

#[test]
fn test_rejected_candidate_writes_nothing_and_unknown_feed_creates_no_directory() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    let before: Vec<_> = std::fs::read_dir(feed_dir(tmp.path())).unwrap().flatten().map(|f| f.file_name()).collect();
    // Stale, malformed and rolled-back candidates change nothing on disk.
    assert!(persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 - 3 * DAY, NOW0).is_err());
    assert!(persist(&store, &mut e, "garbage\n", NOW0 + 1, NOW0 + 1).is_err());
    assert!(persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 - 1, NOW0).is_err());
    let after: Vec<_> = std::fs::read_dir(feed_dir(tmp.path())).unwrap().flatten().map(|f| f.file_name()).collect();
    assert_eq!(before.len(), after.len());
    let m = manifest("nope", FeedSchema::IpListV1, b"1.1.1.1\n", 1, NOW0);
    assert!(store.offer_and_persist(&mut e, "nope", &manifest_bytes(&m), b"1.1.1.1\n", NOW0).is_err());
    assert!(!tmp.path().join("store").join("nope").exists());
    // Repeating the identical candidate is a no-op.
    assert_eq!(persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap(), OfferOutcome::Unchanged);
}

#[test]
fn test_only_two_generations_are_retained_on_disk() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    for i in 0..4 {
        persist(&store, &mut e, &format!("8.8.{}.0/24 ; a\n", i + 1), NOW0 + i, NOW0 + i).unwrap();
    }
    let mut names: Vec<String> =
        std::fs::read_dir(feed_dir(tmp.path())).unwrap().flatten().map(|f| f.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(
        names,
        vec!["CURRENT", "gen-0000000003.data", "gen-0000000003.manifest", "gen-0000000004.data", "gen-0000000004.manifest"]
    );
}

#[test]
fn test_failed_write_keeps_memory_and_disk_selection() {
    if spud_store::fs::current_uid() == 0 {
        return; // directory permissions do not bind root
    }
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    let dir = feed_dir(tmp.path());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 + 10, NOW0 + 10);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err());
    assert_eq!(e.status(NOW0 + 10)[0].generation, Some(1), "engine not advanced");
    let mut e2 = engine(adm());
    assert_eq!(store.restore_all(&mut e2, NOW0 + 10)[0].restored, Some(1));
}

#[test]
fn test_store_root_must_be_private() {
    let tmp = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o755)).tempdir().unwrap();
    assert!(SnapshotStore::open(tmp.path()).is_err());
}

mod props {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Arbitrary bytes in any snapshot file never panic a restore and never install anything unverified.
        #[test]
        fn prop_garbage_files_restore_to_missing_or_verified(
            pointer in proptest::collection::vec(any::<u8>(), 0..64),
            manifest in proptest::collection::vec(any::<u8>(), 0..400),
            data in proptest::collection::vec(any::<u8>(), 0..400),
        ) {
            let tmp = private_dir();
            let root = tmp.path().join("store");
            let store = SnapshotStore::open(&root).unwrap();
            let dir = root.join("ips");
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            for (name, bytes) in [("CURRENT", pointer.clone()), ("gen-0000000001.manifest", manifest), ("gen-0000000001.data", data)] {
                let p = dir.join(name);
                std::fs::write(&p, bytes).unwrap();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            let mut e = engine(adm());
            let _ = store.restore_all(&mut e, NOW0);
            prop_assert_eq!(e.status(NOW0)[0].generation, None);
        }
    }
}

#[test]
fn review_persist_requires_restore_before_reusing_store() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    persist(&store, &mut engine(adm()), "8.8.8.8\n", NOW0, NOW0).unwrap();
    let mut fresh = engine(adm());
    assert_eq!(persist(&store, &mut fresh, "9.9.9.9\n", NOW0 + 1, NOW0 + 1).unwrap_err().code(), "snapshot_pointer");
    let report = store.restore_all(&mut fresh, NOW0 + 2);
    assert_eq!(report[0].restored, Some(1));
    assert_eq!(matches(&fresh, "8.8.8.8", NOW0 + 2), 1);
}

/// Wave 15I: after a fallback the next snapshot took the number of the unusable one. Where that file
/// had been replaced by a link, or its mode changed, every later write was refused for good; and one
/// number stood for two different snapshots.
#[test]
fn wave15i_a_generation_number_is_not_reused_after_a_fallback() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 + 10, NOW0 + 10).unwrap();
    let data = feed_dir(tmp.path()).join("gen-0000000002.data");
    std::fs::rename(&data, tmp.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("moved"), &data).unwrap();
    let mut e2 = engine(adm());
    let rep = &store.restore_all(&mut e2, NOW0 + 20)[0];
    assert_eq!((rep.restored, rep.fell_back), (Some(1), true));
    let out = persist(&store, &mut e2, "7.7.7.0/24 ; c\n", NOW0 + 30, NOW0 + 30);
    assert_eq!(out, Ok(OfferOutcome::Installed { generation: 3, records: 1 }));
    let mut e3 = engine(adm());
    let rep = &store.restore_all(&mut e3, NOW0 + 40)[0];
    assert_eq!((rep.restored, rep.fell_back, rep.errors.len()), (Some(3), false, 0));
    assert_eq!(matches(&e3, "7.7.7.7", NOW0 + 40), 1);
}

/// Wave 15I: a pointer that names one of the last possible numbers must not stop later snapshots.
#[test]
fn wave15i_an_exhausted_pointer_does_not_block_the_feed() {
    for last in [u64::MAX, u64::MAX - 1] {
        let tmp = private_dir();
        let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
        persist(&store, &mut engine(adm()), "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
        std::fs::write(feed_dir(tmp.path()).join("CURRENT"), format!("current={last}\nprevious=1\n")).unwrap();
        let mut e = engine(adm());
        assert_eq!(store.restore_all(&mut e, NOW0 + 1)[0].restored, Some(1));
        assert!(persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 + 2, NOW0 + 2).is_ok(), "{last}");
    }
}

/// Wave 15I: restoring looked through a linked feed directory, and into one that others can write
/// to, both of which saving refuses.
#[test]
fn wave15i_restore_refuses_a_feed_directory_out_of_custody() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    persist(&store, &mut engine(adm()), "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    let dir = feed_dir(tmp.path());
    let refused = || {
        let mut e = engine(adm());
        let rep = store.restore_all(&mut e, NOW0 + 1).remove(0);
        assert_eq!((rep.restored, rep.errors.len(), matches(&e, "8.8.4.4", NOW0 + 1)), (None, 1, 0), "{rep:?}");
    };
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    refused();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::rename(&dir, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
    refused();
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&elsewhere, &dir).unwrap();
    assert_eq!(store.restore_all(&mut engine(adm()), NOW0 + 1)[0].restored, Some(1));
}

/// Wave 15I: a crash inside a write leaves the unfinished temporary file (up to the whole body), and
/// nothing ever removed it.
#[test]
fn wave15i_unfinished_writes_are_pruned() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    persist(&store, &mut e, "8.8.4.0/24 ; a\n", NOW0, NOW0).unwrap();
    let dir = feed_dir(tmp.path());
    let left = [".gen-0000000002.data.tmp-41-9", ".gen-0000000002.manifest.tmp-41-10", ".CURRENT.tmp-41-11"];
    for name in left.into_iter().chain(["owner-note", ".owner.tmp-1"]) {
        std::fs::write(dir.join(name), "partial").unwrap();
    }
    persist(&store, &mut e, "9.9.9.0/24 ; b\n", NOW0 + 10, NOW0 + 10).unwrap();
    for name in left {
        assert!(!dir.join(name).exists(), "{name}");
    }
    assert!(dir.join("owner-note").exists() && dir.join(".owner.tmp-1").exists(), "only this store's own files");
    let mut e2 = engine(adm());
    assert_eq!(store.restore_all(&mut e2, NOW0 + 20)[0].restored, Some(2));
}

#[test]
fn restore_rejects_duplicate_and_reversed_generation_pointers() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let body = crate::engine_tests::LIST;
    let mut e = engine(adm());
    persist(&store, &mut e, body, NOW0, NOW0).unwrap();
    persist(&store, &mut e, body, NOW0 + 1, NOW0 + 1).unwrap();
    for previous in [1, 2] {
        let pointer = feed_dir(tmp.path()).join("CURRENT");
        std::fs::write(pointer, format!("current=1\nprevious={previous}\n")).unwrap();
        let report = store.restore_all(&mut engine(adm()), NOW0 + 2).remove(0);
        assert_eq!((report.restored, report.errors), (None, vec!["snapshot_pointer"]));
    }
}

#[test]
fn stale_writer_cannot_reuse_a_selected_generation() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut first = engine(adm());
    let body = crate::engine_tests::LIST;
    persist(&store, &mut first, body, NOW0, NOW0).unwrap();
    let mut stale = engine(adm());
    store.restore_all(&mut stale, NOW0);
    persist(&store, &mut first, body, NOW0 + 1, NOW0 + 1).unwrap();
    let err = persist(&store, &mut stale, body, NOW0 + 2, NOW0 + 2).unwrap_err();
    assert_eq!(err.code(), "snapshot_pointer");
    let mut fresh = engine(adm());
    assert_eq!(store.restore_all(&mut fresh, NOW0 + 3)[0].restored, Some(2));
    assert_eq!(fresh.current("ips").unwrap().manifest.published_at, NOW0 + 1);
    let pointer = feed_dir(tmp.path()).join("CURRENT");
    std::fs::write(&pointer, "current=3\nprevious=1\n").unwrap();
    assert_eq!(persist(&store, &mut stale, body, NOW0 + 2, NOW0 + 2).unwrap_err().code(), "snapshot_pointer");

    // A damaged MAX-1 selection can be skipped when a free number exists, but not when
    // the only remaining number would replace that very selection.
    let dir = feed_dir(tmp.path());
    let previous = u64::MAX - 2;
    let current = u64::MAX - 1;
    for ext in ["manifest", "data"] {
        std::fs::rename(dir.join(format!("gen-0000000002.{ext}")), dir.join(format!("gen-{previous}.{ext}"))).unwrap();
    }
    std::fs::write(dir.join("CURRENT"), format!("current={current}\nprevious={previous}\n")).unwrap();
    let mut fresh = engine(adm());
    assert_eq!(store.restore_all(&mut fresh, NOW0 + 3)[0].restored, Some(previous));
    let next = manifest("ips", FeedSchema::IpListV1, body.as_bytes(), 3, NOW0 + 4);
    let check = fresh.prepare("ips", &manifest_bytes(&next), body.as_bytes(), NOW0 + 4);
    assert_eq!(check.unwrap_err().code(), "snapshot_pointer", "even an in-memory offer cannot reuse the number");
    assert_eq!(persist(&store, &mut fresh, body, NOW0 + 4, NOW0 + 4).unwrap_err().code(), "snapshot_pointer");
    assert!(!dir.join(format!("gen-{current}.data")).exists());
}

#[test]
fn storage_paths_are_bounded_before_normalization() {
    use crate::bundle_writer::plain_absolute;
    assert_eq!(SnapshotStore::open(Path::new("")).unwrap_err().code(), "bad_bundle_path");
    let long = "/".repeat(4097);
    assert_eq!(plain_absolute(Path::new(&long)).unwrap_err().code(), "bad_bundle_path");
    assert_eq!(plain_absolute(Path::new(&long[..4096])).unwrap(), Path::new("/"));
}

#[test]
fn store_rechecks_its_private_root_and_reads_under_the_admitted_cap() {
    let tmp = private_dir();
    let root = tmp.path().join("store");
    let store = SnapshotStore::open(&root).unwrap();
    let mut e = engine(adm());
    let body = crate::engine_tests::LIST;
    persist(&store, &mut e, body, NOW0, NOW0).unwrap();
    let mut small = adm();
    small[0].max_bytes = 16;
    let report = store.restore_all(&mut engine(small), NOW0 + 1).remove(0);
    assert_eq!((report.restored, report.errors), (None, vec!["file_too_large"]));
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(store.restore_all(&mut engine(adm()), NOW0 + 1)[0].errors, vec!["directory_permissions"]);
    let err = persist(&store, &mut e, body, NOW0 + 1, NOW0 + 1).unwrap_err();
    assert_eq!(err.code(), "directory_permissions");
}

#[test]
fn pruning_leaves_unrelated_and_lookalike_files_untouched() {
    let tmp = private_dir();
    let store = SnapshotStore::open(&tmp.path().join("store")).unwrap();
    let mut e = engine(adm());
    let body = crate::engine_tests::LIST;
    persist(&store, &mut e, body, NOW0, NOW0).unwrap();
    let dir = feed_dir(tmp.path());
    let names = [
        "gen-0000000012.review",
        "gen-0000000012.data.saved",
        "gen-12.data",
        ".gen-owner.tmp-1-2",
        ".CURRENT.tmp-owner",
        ".gen-0000000012.data.tmp-1-extra",
    ];
    for name in names {
        std::fs::write(dir.join(name), b"unrelated").unwrap();
    }
    persist(&store, &mut e, body, NOW0 + 1, NOW0 + 1).unwrap();
    for name in names {
        assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"unrelated");
    }
}
