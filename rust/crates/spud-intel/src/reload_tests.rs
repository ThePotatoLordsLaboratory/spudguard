//! Reload: taking up new files, and never losing the good snapshot to bad ones.

use crate::bundle_writer::*;
use crate::bundle_writer_tests::{metadata, private_dir, record};
use crate::context::{AddrRole, Authority, Exception, Freshness, IntelLookup, Observation};
use crate::engine::FeedState;
use crate::engine_tests::{DAY, NOW0};
use crate::manifest::fixtures::{admission, manifest, manifest_bytes};
use crate::manifest::{FeedManifest, FeedSchema, IntelConfig};
use crate::reload::*;
use crate::threat_brief::{AdvisoryClass, AdvisoryLookup, AlertContext};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

const OFFICIAL: AdvisoryClass = AdvisoryClass::OfficialAdvisory;
const UNVERIFIED: AdvisoryClass = AdvisoryClass::EarlySignalUnverified;

/// One feed `brief` in a private directory.
struct World {
    dir: tempfile::TempDir,
    schema: FeedSchema,
    intel: ReloadableIntel,
}

impl World {
    fn new(schema: FeedSchema) -> Self {
        let dir = private_dir();
        let config = IntelConfig { enabled: true, feeds: vec![admission("brief", schema)] };
        let intel = ReloadableIntel::new(&config, vec![FeedFiles::beside("brief", &dir.path().join("b.manifest"))]).unwrap();
        World { dir, schema, intel }
    }

    /// A world that already holds a bundle about `oldhttpd`, published at `NOW0`.
    fn loaded() -> Self {
        let mut w = World::new(FeedSchema::ThreatBriefV1);
        w.write("oldhttpd", NOW0);
        assert_eq!(w.reload(NOW0).outcome, ReloadOutcome::Loaded { generation: 1, records: 1 });
        w
    }

    fn manifest(&self) -> PathBuf {
        self.dir.path().join("b.manifest")
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("b.data")
    }

    fn write(&self, product: &str, at: i64) -> WrittenBundle {
        let class = if self.schema == FeedSchema::EarlySignalV1 { UNVERIFIED } else { OFFICIAL };
        let records = [record("R-1", class, product)];
        write_threat_brief_bundle(self.dir.path(), "b", &metadata(self.schema, at), &records, at).unwrap()
    }

    /// Write both files past the writer, with a manifest that fits the body.
    fn write_raw(&self, body: &str, at: i64) {
        put(&self.data(), body.as_bytes());
        put(&self.manifest(), &manifest_bytes(&manifest("brief", self.schema, body.as_bytes(), 1, at)));
    }

    fn reload(&mut self, now: i64) -> FeedReload {
        let report = self.intel.maybe_reload(now);
        assert_eq!((report.authority, report.feeds.len()), (Authority::None, 1));
        assert_eq!(self.intel.last_reload("brief"), report.feed("brief"));
        report.feeds.into_iter().next().unwrap()
    }

    fn about(&self, product: &str, now: i64) -> AdvisoryLookup {
        self.intel.advisories(&AlertContext::default().with_product_family(product).unwrap(), now)
    }

    /// The last check failed with `code`, and what was held before still answers.
    fn assert_kept(&mut self, code: &'static str, now: i64) {
        let f = self.reload(now);
        assert_eq!(f.outcome, ReloadOutcome::Failed { code });
        assert_eq!((f.held_generation, f.state), (Some(1), FeedState::Fresh), "{code}");
        let l = self.about("oldhttpd", now);
        assert_eq!(l.hits.len(), 1, "{code}: the last good snapshot is kept");
        assert!(l.hits[0].stale && l.snapshots[0].last_known_good, "{code}: and said to be a fallback");
        assert!(self.about("newhttpd", now).hits.is_empty(), "{code}");
    }
}

fn put(path: &Path, bytes: &[u8]) {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, bytes).unwrap();
    mode(path, 0o600);
}

fn mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
}

// ----- taking up what is good -----

#[test]
fn test_load_then_unchanged_then_reload_without_a_new_engine() {
    let mut w = World::new(FeedSchema::ThreatBriefV1);
    assert!(w.intel.last_reload("brief").is_none() && w.intel.loaded_digests("brief").is_none());
    let written = w.write("oldhttpd", NOW0);
    let f = w.reload(NOW0);
    assert_eq!(f.outcome, ReloadOutcome::Loaded { generation: 1, records: 1 });
    assert_eq!((f.files_read, f.held_generation, f.state), (true, Some(1), FeedState::Fresh));
    let digests = w.intel.loaded_digests("brief").unwrap();
    assert_eq!((&digests.manifest_sha256, &digests.data_sha256), (&written.manifest_sha256, &written.data_sha256));

    let f = w.reload(NOW0 + 1);
    assert_eq!((f.outcome, f.files_read), (ReloadOutcome::Unchanged, false), "no file is opened");

    let l = w.about("oldhttpd", NOW0 + 1);
    assert_eq!((l.hits.len(), l.authority, l.hits[0].authority), (1, Authority::None, Authority::None));
    assert!(w.about("newhttpd", NOW0 + 1).hits.is_empty());

    let written = w.write("newhttpd", NOW0 + 10);
    let f = w.reload(NOW0 + 10);
    assert_eq!((f.outcome, f.files_read), (ReloadOutcome::Reloaded { generation: 2, records: 1 }, true));
    assert_eq!(w.intel.loaded_digests("brief").unwrap().data_sha256, written.data_sha256);
    let l = w.about("newhttpd", NOW0 + 10);
    assert_eq!((l.hits.len(), l.hits[0].stale, l.authority), (1, false, Authority::None));
    assert!(w.about("oldhttpd", NOW0 + 10).hits.is_empty());
    assert!(!w.reload(NOW0 + 11).files_read);
}

#[test]
fn test_forced_and_rewritten_identical_files_are_read_but_unchanged() {
    let mut w = World::loaded();
    let f = w.intel.force_reload(NOW0 + 1).feeds.remove(0);
    assert_eq!((f.outcome, f.files_read), (ReloadOutcome::Unchanged, true));
    w.write("oldhttpd", NOW0);
    let f = w.reload(NOW0 + 2);
    assert_eq!((f.outcome, f.files_read, f.held_generation), (ReloadOutcome::Unchanged, true, Some(1)));
    assert!(!w.reload(NOW0 + 3).files_read);
    assert!(!w.about("oldhttpd", NOW0 + 3).hits[0].stale);
}

/// An edit in place that keeps length and modification time still shows in the change time.
#[test]
fn test_edit_with_restored_modification_time_is_noticed() {
    let mut w = World::loaded();
    let before = std::fs::metadata(w.data()).unwrap();
    let body = std::fs::read_to_string(w.data()).unwrap().replace("oldhttpd", "evilhttp");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let file = std::fs::OpenOptions::new().write(true).open(w.data()).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&file, body.as_bytes(), 0).unwrap();
    file.set_modified(before.modified().unwrap()).unwrap();
    let after = std::fs::metadata(w.data()).unwrap();
    assert_eq!((before.len(), before.modified().unwrap()), (after.len(), after.modified().unwrap()));
    w.assert_kept("digest_mismatch", NOW0 + 1);
}

#[test]
fn test_old_files_are_held_at_first_but_never_replace_a_snapshot() {
    // As after a restart: late, and said to be.
    let mut w = World::new(FeedSchema::ThreatBriefV1);
    w.write("oldhttpd", NOW0);
    let f = w.reload(NOW0 + DAY + 1);
    assert_eq!((f.outcome, f.state), (ReloadOutcome::Loaded { generation: 1, records: 1 }, FeedState::Stale));
    let l = w.about("oldhttpd", NOW0 + DAY + 1);
    assert!(l.hits[0].stale && l.stale_snapshot);

    let mut w = World::new(FeedSchema::ThreatBriefV1);
    w.write("oldhttpd", NOW0);
    let f = w.reload(NOW0 + 2 * DAY + 1);
    assert_eq!((f.held_generation, f.state), (Some(1), FeedState::Expired));
    assert!(w.about("oldhttpd", NOW0 + 2 * DAY + 1).hits.is_empty());

    // As a replacement: refused. Newer than the held one, but already out of date.
    w.write("newhttpd", NOW0 + 5);
    assert_eq!(w.reload(NOW0 + 5 + DAY + 1).outcome, ReloadOutcome::Failed { code: "stale_feed" });
    // Older than the held one: refused.
    let mut w = World::loaded();
    w.write("newhttpd", NOW0 - 5);
    w.assert_kept("timestamp_rollback", NOW0 + 1);
}

#[test]
fn test_manifest_only_change_is_not_silently_ignored() {
    let mut w = World::loaded();
    let mut m = FeedManifest::parse(&std::fs::read(w.manifest()).unwrap()).unwrap();
    m.version = "another-label".into();
    put(&w.manifest(), &manifest_bytes(&m));
    w.assert_kept("timestamp_rollback", NOW0 + 1);
}

#[test]
fn test_feeds_fail_alone_and_ip_lists_are_forwarded() {
    let dir = private_dir();
    let config = IntelConfig {
        enabled: true,
        feeds: vec![admission("brief", FeedSchema::ThreatBriefV1), admission("ips", FeedSchema::IpListV1)],
    };
    let files = ["brief", "ips"].map(|id| FeedFiles::beside(id, &dir.path().join(format!("{id}.manifest")))).to_vec();
    let mut intel = ReloadableIntel::new(&config, files).unwrap();
    let list = b"9.9.9.0/24 ; ref-a\n";
    put(&dir.path().join("ips.data"), list);
    put(&dir.path().join("ips.manifest"), &manifest_bytes(&manifest("ips", FeedSchema::IpListV1, list, 1, NOW0)));

    let report = intel.maybe_reload(NOW0);
    assert_eq!(report.feed("brief").unwrap().outcome, ReloadOutcome::Failed { code: "db_missing" });
    assert_eq!(report.feed("brief").unwrap().state, FeedState::Missing);
    assert_eq!(report.feed("ips").unwrap().outcome, ReloadOutcome::Loaded { generation: 1, records: 1 });
    let obs = Observation::new(AddrRole::Source, "9.9.9.9".parse().unwrap(), NOW0, NOW0, "flow", None).unwrap();
    assert_eq!(intel.match_ip(&obs, NOW0), intel.engine().match_ip(&obs, NOW0));
    assert_eq!(intel.match_ip(&obs, NOW0)[0].authority, Authority::None);
    assert!(intel.kev("CVE-2099-0001", NOW0).is_empty());
    let quiet = Exception::new("receipt-1", "ips", "9.9.9.0/24".parse().unwrap(), NOW0, NOW0 + DAY).unwrap();
    intel.set_exceptions(vec![quiet]).unwrap();
    assert!(intel.match_ip(&obs, NOW0)[0].exception.is_some());
    let report = serde_json::to_value(&report).unwrap();
    assert_eq!(report["authority"], "none");
    assert_eq!(report["feeds"][0]["outcome"]["failed"]["code"], "db_missing");
}

// ----- refusing what is bad -----

#[test]
fn test_bad_files_keep_the_last_good_snapshot() {
    let new_bundle = || {
        let w = World::loaded();
        w.write("newhttpd", NOW0 + 1);
        w
    };
    let now = NOW0 + 2;

    let mut w = new_bundle();
    put(&w.data(), &std::fs::read_to_string(w.data()).unwrap().replace("newhttpd", "newhttpx").into_bytes());
    w.assert_kept("digest_mismatch", now);

    let mut w = new_bundle();
    put(&w.data(), b"{}");
    w.assert_kept("size_mismatch", now);

    let mut w = new_bundle();
    put(&w.manifest(), b"{not json");
    let ReloadOutcome::Failed { code } = w.reload(now).outcome else { panic!("a broken manifest was taken") };
    w.assert_kept(code, now);

    // Longer than any manifest, and longer than the feed may be.
    let mut w = new_bundle();
    put(&w.manifest(), &vec![b' '; crate::limits::MAX_MANIFEST_BYTES + 1]);
    w.assert_kept("file_too_large", now);
    let mut w = new_bundle();
    put(&w.data(), &vec![b' '; (1 << 20) + 1]);
    w.assert_kept("file_too_large", now);

    // Missing.
    for path in [World::manifest, World::data] {
        let mut w = new_bundle();
        std::fs::remove_file(path(&w)).unwrap();
        w.assert_kept("db_missing", now);
    }
}

#[test]
fn test_files_out_of_custody_keep_the_last_good_snapshot() {
    let now = NOW0 + 2;
    for path in [World::manifest, World::data] {
        // Readable or writable by others, whether or not the files changed.
        for (changed, bits) in [(false, 0o644), (true, 0o644), (true, 0o620), (true, 0o4600)] {
            let mut w = World::loaded();
            if changed {
                w.write("newhttpd", NOW0 + 1);
            }
            mode(&path(&w), bits);
            w.assert_kept("file_permissions", now);
        }
        // A link to an otherwise good file.
        let mut w = World::loaded();
        w.write("newhttpd", NOW0 + 1);
        let elsewhere = w.dir.path().join("elsewhere");
        std::fs::rename(path(&w), &elsewhere).unwrap();
        symlink(&elsewhere, path(&w)).unwrap();
        w.assert_kept("symbolic_path_refused", now);
        std::fs::remove_file(path(&w)).unwrap();
        std::fs::hard_link(&elsewhere, path(&w)).unwrap();
        w.assert_kept("file_hard_linked", now);
        std::fs::remove_file(path(&w)).unwrap();
        std::fs::create_dir(path(&w)).unwrap();
        w.assert_kept("not_regular_file", now);
    }
    let mut w = World::loaded();
    mode(w.dir.path(), 0o755);
    w.assert_kept("directory_permissions", now);
}

#[test]
fn test_linked_directory_is_refused_however_it_is_spelled() {
    let root = private_dir();
    let real = root.path().join("real");
    std::fs::create_dir(&real).unwrap();
    mode(&real, 0o700);
    write_threat_brief_bundle(
        &real,
        "b",
        &metadata(FeedSchema::ThreatBriefV1, NOW0),
        &[record("R", OFFICIAL, "oldhttpd")],
        NOW0,
    )
    .unwrap();
    symlink(&real, root.path().join("link")).unwrap();
    let config = IntelConfig { enabled: true, feeds: vec![admission("brief", FeedSchema::ThreatBriefV1)] };
    let outcome = |path: PathBuf| {
        ReloadableIntel::new(&config, vec![FeedFiles::beside("brief", &path)]).unwrap().maybe_reload(NOW0).feeds.remove(0).outcome
    };
    for dir in ["link", "link/", "link/."] {
        let path = PathBuf::from(format!("{}/{dir}/b.manifest", root.path().display()));
        assert_eq!(outcome(path), ReloadOutcome::Failed { code: "symbolic_path_refused" }, "{dir}");
    }
    assert_eq!(outcome(real.join("b.manifest")), ReloadOutcome::Loaded { generation: 1, records: 1 });
}

#[test]
fn test_official_claim_in_early_signals_keeps_the_last_good_snapshot() {
    let mut w = World::new(FeedSchema::EarlySignalV1);
    w.write("oldhttpd", NOW0);
    w.reload(NOW0);
    let body = |class: &str| {
        serde_json::json!({"schema": "spudguard.threat_brief.v1", "retrieved_at": NOW0 + 1, "expires_at": NOW0 + DAY,
            "records": [{"id": "R-1", "class": class, "source": "synthetic-source", "cves": ["CVE-2099-0001"],
                         "products": ["newhttpd"], "summary": "Request parsing flaw."}]})
        .to_string()
    };
    for class in ["official_kev", "official_advisory"] {
        w.write_raw(&body(class), NOW0 + 1);
        w.assert_kept("unverified_claim", NOW0 + 2);
    }
    // Only the claim was wrong.
    w.write_raw(&body("early_signal_unverified"), NOW0 + 1);
    assert_eq!(w.reload(NOW0 + 2).outcome, ReloadOutcome::Reloaded { generation: 2, records: 1 });
    assert!(w.about("newhttpd", NOW0 + 2).hits[0].unverified);
}

/// A bad file does not buy the old snapshot any time.
#[test]
fn test_kept_snapshot_still_goes_stale_and_expires() {
    let mut w = World::loaded();
    w.write("newhttpd", NOW0 + 1);
    put(&w.data(), b"{}");
    w.assert_kept("size_mismatch", NOW0 + DAY);

    let f = w.reload(NOW0 + 2 * DAY);
    assert_eq!((f.held_generation, f.state), (Some(1), FeedState::Stale));
    assert_eq!(w.about("oldhttpd", NOW0 + 2 * DAY).hits[0].freshness, Freshness::Stale);

    let f = w.reload(NOW0 + 2 * DAY + 1);
    assert!(matches!(f.outcome, ReloadOutcome::Failed { .. }));
    assert_eq!((f.held_generation, f.state), (Some(1), FeedState::Expired));
    let l = w.about("oldhttpd", NOW0 + 2 * DAY + 1);
    assert!(l.hits.is_empty() && l.expired_snapshot);
}

#[test]
fn test_unchanged_files_expire_too() {
    let mut w = World::loaded();
    for (now, state, hits) in [
        (NOW0 + DAY, FeedState::Fresh, 1),
        (NOW0 + DAY + 1, FeedState::Stale, 1),
        (NOW0 + 2 * DAY, FeedState::Stale, 1),
        (NOW0 + 2 * DAY + 1, FeedState::Expired, 0),
    ] {
        let f = w.reload(now);
        assert_eq!((f.outcome, f.files_read, f.state), (ReloadOutcome::Unchanged, false, state));
        assert_eq!(w.about("oldhttpd", now).hits.len(), hits);
    }
}

#[test]
fn test_recovery_after_a_failure() {
    let mut w = World::loaded();
    mode(&w.data(), 0o644);
    w.assert_kept("file_permissions", NOW0 + 1);
    assert!(!w.reload(NOW0 + 1).files_read, "a file out of custody is not opened");
    mode(&w.data(), 0o600);
    let f = w.reload(NOW0 + 2);
    assert_eq!((f.outcome, f.files_read), (ReloadOutcome::Unchanged, true), "read again, not taken on trust");
    let l = w.about("oldhttpd", NOW0 + 2);
    assert!(!l.hits[0].stale && !l.snapshots[0].last_known_good, "no longer a fallback");

    // A crash between the writer's two renames: new body, old manifest.
    let old = std::fs::read(w.manifest()).unwrap();
    w.write("newhttpd", NOW0 + 5);
    let new = std::fs::read(w.manifest()).unwrap();
    put(&w.manifest(), &old);
    let ReloadOutcome::Failed { .. } = w.reload(NOW0 + 6).outcome else { panic!("a torn pair was taken") };
    assert_eq!(w.about("oldhttpd", NOW0 + 6).hits.len(), 1);
    put(&w.manifest(), &new);
    assert_eq!(w.reload(NOW0 + 7).outcome, ReloadOutcome::Reloaded { generation: 2, records: 1 });
    assert!(!w.about("newhttpd", NOW0 + 7).hits[0].stale);
}

// ----- configuration -----

#[test]
fn test_disabled_reads_nothing() {
    let w = World::loaded();
    let config = IntelConfig { enabled: false, feeds: vec![admission("brief", FeedSchema::ThreatBriefV1)] };
    let mut intel = ReloadableIntel::new(&config, vec![FeedFiles::beside("brief", &w.manifest())]).unwrap();
    for report in [intel.maybe_reload(NOW0), intel.force_reload(NOW0)] {
        let f = &report.feeds[0];
        assert_eq!((f.outcome, f.files_read), (ReloadOutcome::Failed { code: "intel_disabled" }, false));
        assert_eq!((f.held_generation, f.state), (None, FeedState::Missing));
    }
}

#[test]
fn test_bad_configuration_is_refused_at_once() {
    let config =
        IntelConfig { enabled: true, feeds: vec![admission("a", FeedSchema::ThreatBriefV1), admission("b", FeedSchema::EarlySignalV1)] };
    let code = |files: &[(&str, &str)]| {
        let files = files.iter().map(|(id, path)| FeedFiles::beside(id, Path::new(path))).collect();
        ReloadableIntel::new(&config, files).err().map(|e| e.code())
    };
    assert_eq!(code(&[("a", "/srv/example/a.manifest"), ("b", "/srv/example/b.manifest")]), None);
    assert_eq!(code(&[]), None);
    assert_eq!(code(&[("c", "/srv/example/c.manifest")]), Some("unknown_feed"));
    assert_eq!(code(&[("a", "/srv/example/a.manifest"), ("a", "/srv/example/b.manifest")]), Some("duplicate_feed"));
    assert_eq!(code(&[("a", "example/a.manifest")]), Some("bad_bundle_path"));
    assert_eq!(code(&[("a", "/srv/example/../a.manifest")]), Some("bad_bundle_path"));
    assert_eq!(code(&[("a", "/srv/example/a.data")]), Some("bad_bundle_path"), "the body is the manifest");
    assert_eq!(code(&[("a", "/srv/example/x.manifest"), ("b", "/srv//example/x.txt")]), Some("bad_bundle_path"));
    let too_many = IntelConfig { enabled: true, feeds: (0..5).map(|i| admission(&format!("f{i}"), FeedSchema::IpListV1)).collect() };
    assert!(ReloadableIntel::new(&too_many, Vec::new()).is_err());
}

#[test]
fn nested_directory_links_are_refused_for_feeds_and_snapshot_creation() {
    let root = private_dir();
    let real = root.path().join("real");
    let dir = real.join("nested");
    std::fs::create_dir_all(&dir).unwrap();
    mode(&dir, 0o700);
    let meta = metadata(FeedSchema::ThreatBriefV1, NOW0);
    let records = [record("R", OFFICIAL, "examplehttpd")];
    write_threat_brief_bundle(&dir, "b", &meta, &records, NOW0).unwrap();
    let alias = root.path().join("alias");
    symlink(&real, &alias).unwrap();
    let nested = alias.join("nested");
    let config = IntelConfig { enabled: true, feeds: vec![admission("brief", FeedSchema::ThreatBriefV1)] };
    let source = FeedFiles::beside("brief", &nested.join("b.manifest"));
    let mut intel = ReloadableIntel::new(&config, vec![source]).unwrap();
    let report = intel.maybe_reload(NOW0).feeds.remove(0);
    assert_eq!(report.outcome, ReloadOutcome::Failed { code: "directory_permissions" });
    assert!(!report.files_read && report.held_generation.is_none());
    assert!(write_threat_brief_bundle(&nested, "other", &meta, &records, NOW0).is_err());
    assert!(!dir.join("other.data").exists());
    assert!(crate::store::SnapshotStore::open(&nested.join("store")).is_err());
    assert!(!dir.join("store").exists());
}

#[test]
fn bounded_feed_reader_uses_the_pinned_directory_and_rechecks_member_identity() {
    use crate::store::FeedFile;
    let root = private_dir();
    let dir = root.path().join("selected");
    std::fs::create_dir(&dir).unwrap();
    mode(&dir, 0o700);
    let path = dir.join("record");
    put(&path, b"selected");
    let pinned = FeedFile::inspect(&path, 8).unwrap();
    std::fs::rename(&dir, root.path().join("moved")).unwrap();
    std::fs::create_dir(&dir).unwrap();
    mode(&dir, 0o700);
    put(&path, b"replaced");
    assert_eq!(pinned.read().unwrap(), b"selected");
    let checked = FeedFile::inspect(&path, 8).unwrap();
    std::fs::rename(&path, dir.join("old")).unwrap();
    put(&path, b"new file");
    assert!(matches!(checked.read(), Err(spud_store::StoreError::PathChanged)));
    let checked = FeedFile::inspect(&path, 8).unwrap();
    mode(&path, 0o644);
    assert!(matches!(checked.read(), Err(spud_store::StoreError::BadMode)));
}

#[test]
fn oversized_brief_is_refused_before_either_file_opens() {
    use crate::limits::{MAX_BODY_BYTES, MAX_BRIEF_BYTES, MAX_MANIFEST_BYTES};
    let mut w = World::loaded();
    let mut admission = admission("brief", FeedSchema::ThreatBriefV1);
    admission.max_bytes = MAX_BODY_BYTES;
    let config = IntelConfig { enabled: true, feeds: vec![admission] };
    w.intel = ReloadableIntel::new(&config, vec![FeedFiles::beside("brief", &w.manifest())]).unwrap();
    assert_eq!(w.reload(NOW0).held_generation, Some(1));
    for (path, limit) in [(w.data(), MAX_BRIEF_BYTES), (w.manifest(), MAX_MANIFEST_BYTES)] {
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(limit as u64 + 1).unwrap();
        let f = w.reload(NOW0 + 1);
        assert_eq!(f.outcome, ReloadOutcome::Failed { code: "file_too_large" });
        assert!(!f.files_read);
        assert_eq!(f.held_generation, Some(1));
        assert!(w.about("oldhttpd", NOW0 + 1).stale_snapshot);
        w.write("oldhttpd", NOW0);
    }
}
