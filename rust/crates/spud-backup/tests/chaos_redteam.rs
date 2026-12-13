//! Wave 19E chaos and red-team suite for backups: a job that died half way, an archive somebody
//! changed, and a clock that jumps.
//!
//! The rule under test: a changed archive is refused, or what comes out is exactly what went in.
//! Two things it does not claim. A v1 manifest's `created_at` is not authenticated by the snapshot
//! itself; the restore drill, which knows the recorded digest of the manifest, catches a change to
//! it. And nothing in this crate prunes backups, so "pruning" here means that no operation, at any
//! clock, removes or replaces one, and that the posture report never drops a recovery point.
#![forbid(unsafe_code)]

use spud_backup::incremental::{ObjectVerifier, cache_object};
use spud_backup::manager_snapshot as manager;
use spud_backup::posture::{
    Answer, Assurance, BackupEvidence, EVIDENCE_SCHEMA, EvaluationClock, Finding, Hold, MaxAges, Outcome, PointEvidence,
    PostureState, TargetEvidence, TargetPosture, VaultEvidence, VerificationEvidence, evaluate,
};
use spud_backup::restore_drill::{DrillRequest, DrillSource, archive_digest, run_disposable_restore_drill};
use spud_backup::snapshot::{self, CasePart, FetchObjects, LedgerPart, SnapshotVerifier};
use spud_backup::{BackupError, Budget, FileFact, archive, budget::Clock, bundle, export, wire};
use spud_proto::{Sha256Hex, Value, digest::sha256_hex};
use spud_store::{Db, DbPath, OpenOptions};
use std::collections::BTreeMap;
use std::fs::Permissions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

type Result<T> = std::result::Result<T, BackupError>;

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
}
fn put(p: &Path, data: &[u8]) {
    std::fs::write(p, data).unwrap();
    chmod(p, 0o600);
}
fn db(p: &Path) -> Db {
    spud_store::open_rw(&DbPath::new(p).unwrap(), &OpenOptions::python_shared()).unwrap()
}
fn entries(p: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}
/// Everything below a folder: mode, links and bytes.
type Inventory = BTreeMap<PathBuf, (u32, u64, Vec<u8>)>;

fn inventory(root: &Path) -> Inventory {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p.clone());
            }
            let data = if m.is_file() { std::fs::read(&p).unwrap() } else { Vec::new() };
            out.insert(p, (m.mode(), m.nlink(), data));
        }
    }
    out
}
/// Copy a directory tree, owner-only.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    chmod(to, 0o700);
    for name in entries(from) {
        let (a, b) = (from.join(&name), to.join(&name));
        if a.is_dir() {
            copy_tree(&a, &b);
        } else {
            put(&b, &std::fs::read(&a).unwrap());
        }
    }
}
/// Run `f` on a thread of its own and fail, rather than hang the suite, when it does not return.
fn in_time<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("{what}: hung or panicked"))
}

/// A wall clock that says whatever the test wants; the monotonic one always runs forward.
struct At(f64);
impl Clock for At {
    fn monotonic(&self) -> Duration {
        Duration::from_secs(5)
    }
    fn wall(&self) -> f64 {
        self.0
    }
}
fn at(wall: f64) -> Budget {
    Budget::after(Arc::new(At(wall)), Duration::from_secs(30))
}

/// The three v1 stores: one unfinished event with three failed attempts, one audit entry.
fn fixture(root: &Path) {
    let q = db(&root.join("queue.sqlite"));
    q.execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,state TEXT,attempts INTEGER,result TEXT,created REAL,updated REAL);CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT,archived REAL);").unwrap();
    let e = Value::Object(spud_proto::map_of([("event_id", "fixture-one"), ("detector_severity", "high")]));
    q.execute(
        "INSERT INTO events VALUES('fixture-one',?1,?2,'incomplete',3,NULL,1000,1000)",
        rusqlite::params![spud_proto::canonical::to_string(&e), spud_proto::digest::digest_value(&e).as_str()],
    )
    .unwrap();
    let l = db(&root.join("ledger.sqlite"));
    l.execute_batch("CREATE TABLE entries(seq INTEGER PRIMARY KEY,kind TEXT,body TEXT,previous TEXT,hash TEXT);CREATE TABLE ledger_head(id INTEGER PRIMARY KEY,seq INTEGER,hash TEXT);CREATE TABLE ledger_parts(phase TEXT);").unwrap();
    let (previous, value) = (Sha256Hex::zero(), Value::from("retained failure"));
    let hash = spud_proto::digest::ledger_entry_hash("failure", &value, &previous);
    l.execute(
        "INSERT INTO entries VALUES(1,'failure',?1,?2,?3)",
        rusqlite::params![spud_proto::canonical::to_string(&value), previous.as_str(), hash.as_str()],
    )
    .unwrap();
    l.execute("INSERT INTO ledger_head VALUES(1,1,?1)", [hash.as_str()]).unwrap();
    let cold = db(&root.join("archive.sqlite"));
    cold.execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,state TEXT,attempts INTEGER,result TEXT,created REAL,updated REAL,archived REAL,notification TEXT,delivery_attempts TEXT,record_digest TEXT);").unwrap();
}
fn exported_at(root: &Path, budget: &Budget) -> Result<Vec<u8>> {
    let temp = dir();
    let mut bytes = Vec::new();
    let done = export::export_snapshot(&mut bytes, root, temp.path(), None, budget);
    assert!(entries(temp.path()).is_empty(), "export left staging behind");
    done.map(|()| bytes)
}
fn exported() -> Vec<u8> {
    let source = dir();
    fixture(source.path());
    exported_at(source.path(), &at(1000.0)).unwrap()
}

// --- v1: the snapshot directory ------------------------------------------------------------------

/// An honest snapshot and the digest it is recorded under.
struct Honest {
    home: tempfile::TempDir,
    digest: Sha256Hex,
}
impl Honest {
    fn new() -> Self {
        let home = dir();
        let snap = bundle::receive_bundle(exported().as_slice(), home.path(), "snap", &Budget::default()).unwrap();
        let digest = archive_digest(DrillSource::Snapshot(&snap), &Budget::default()).unwrap();
        Self { home, digest }
    }
    fn path(&self) -> PathBuf {
        self.home.path().join("snap")
    }
    /// A copy of it, to be damaged.
    fn copy(&self) -> (tempfile::TempDir, PathBuf) {
        let home = dir();
        let snap = home.path().join("snap");
        copy_tree(&self.path(), &snap);
        (home, snap)
    }
}
/// Whether the drill, which knows the recorded digest, calls the snapshot restorable.
fn drill_passes(snap: &Path, digest: &Sha256Hex) -> bool {
    let scratch = dir();
    let request = DrillRequest::new(digest.clone());
    let report = run_disposable_restore_drill(DrillSource::Snapshot(snap), &scratch.path().join("d"), &request, &Budget::default());
    assert!(entries(scratch.path()).is_empty(), "a drill leaves nothing behind");
    match report {
        Ok(r) => {
            assert_eq!(r.failure().is_none(), r.integrity_check_passed() && r.application_check_passed());
            r.failure().is_none()
        }
        Err(_) => false,
    }
}
/// Neither way to restore it accepts it, nothing is published or left, and it stays as it was.
fn refused(snap: &Path, digest: &Sha256Hex, what: &str) {
    let before = inventory(snap);
    let parent = dir();
    let restored = archive::restore_snapshot(snap, parent.path(), "out", &Budget::default());
    assert!(restored.is_err(), "{what}: restored");
    assert!(entries(parent.path()).is_empty(), "{what}: left something behind");
    assert!(!drill_passes(snap, digest), "{what}: the drill passed");
    assert_eq!(inventory(snap), before, "{what}: the evidence changed");
}
const MEMBERS: [&str; 4] = ["archive.sqlite", "ledger.sqlite", "manifest.json", "queue.sqlite"];

#[test]
fn an_untouched_snapshot_restores_and_drills() {
    let honest = Honest::new();
    assert!(drill_passes(&honest.path(), &honest.digest));
    let parent = dir();
    let out = archive::restore_snapshot(&honest.path(), parent.path(), "out", &Budget::default()).unwrap();
    assert_eq!(entries(&out), MEMBERS);
    let q = spud_store::open_ro(&DbPath::new(out.join("queue.sqlite")).unwrap(), &OpenOptions::read_only()).unwrap();
    let kept: (String, i64) = q.query_row("SELECT state, attempts FROM events", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(kept, ("incomplete".into(), 3), "the unfinished case and its failures are kept");
}

#[test]
fn every_member_cut_short_grown_missing_or_swapped_is_refused() {
    let honest = Honest::new();
    for name in MEMBERS {
        let good = std::fs::read(honest.path().join(name)).unwrap();
        let n = good.len();
        let mut grown = good.clone();
        grown.push(if name == "manifest.json" { b'x' } else { 0 });
        let mut damaged: Vec<(String, Vec<u8>)> =
            [0, 1, n / 2, n - 1].iter().map(|k| (format!("{name} cut to {k}"), good[..*k].to_vec())).collect();
        damaged.push((format!("{name} grown"), grown));
        for other in MEMBERS.iter().filter(|o| **o != name) {
            damaged.push((format!("{name} is {other}"), std::fs::read(honest.path().join(other)).unwrap()));
        }
        for (what, data) in damaged {
            let (_home, snap) = honest.copy();
            put(&snap.join(name), &data);
            refused(&snap, &honest.digest, &what);
        }
        let (_home, snap) = honest.copy();
        std::fs::remove_file(snap.join(name)).unwrap();
        refused(&snap, &honest.digest, &format!("{name} missing"));
    }
    let (_home, snap) = honest.copy();
    for name in MEMBERS {
        std::fs::remove_file(snap.join(name)).unwrap();
    }
    refused(&snap, &honest.digest, "empty");
}

#[test]
fn one_changed_bit_in_any_database_is_refused() {
    let honest = Honest::new();
    let (_home, snap) = honest.copy();
    for name in ["archive.sqlite", "ledger.sqlite", "queue.sqlite"] {
        let good = std::fs::read(snap.join(name)).unwrap();
        // All of the header, the last byte, and every 211th (a prime) between.
        for at in (0..100).chain((100..good.len()).step_by(211)).chain([good.len() - 1]) {
            let mut bad = good.clone();
            bad[at] ^= 1 << (at % 8);
            put(&snap.join(name), &bad);
            refused(&snap, &honest.digest, &format!("{name} byte {at}"));
        }
        put(&snap.join(name), &good);
    }
    assert!(drill_passes(&snap, &honest.digest), "and the repaired copy is good again");
}

#[test]
fn any_changed_or_cut_manifest_fails_the_drill_and_never_changes_what_is_restored() {
    let honest = Honest::new();
    let (_home, snap) = honest.copy();
    let file = snap.join("manifest.json");
    let good = std::fs::read(&file).unwrap();
    let mut variants: Vec<(String, Vec<u8>)> =
        (0..good.len()).map(|k| (format!("manifest cut to {k}"), good[..k].to_vec())).collect();
    for at in 0..good.len() {
        for bit in [0x01, 0x20, 0x80] {
            let mut bad = good.clone();
            bad[at] ^= bit;
            variants.push((format!("manifest byte {at} ^ {bit:#x}"), bad));
        }
    }
    let originals: Vec<Vec<u8>> = MEMBERS.iter().map(|n| std::fs::read(snap.join(n)).unwrap()).collect();
    let mut accepted = 0;
    for (what, data) in variants {
        put(&file, &data);
        assert!(!drill_passes(&snap, &honest.digest), "{what}");
        // Without the recorded digest only `created_at` is unchecked; the stores are exact.
        let parent = dir();
        if let Ok(out) = archive::restore_snapshot(&snap, parent.path(), "out", &Budget::default()) {
            accepted += 1;
            for (name, original) in MEMBERS.iter().zip(&originals).filter(|(n, _)| **n != "manifest.json") {
                assert_eq!(&std::fs::read(out.join(name)).unwrap(), original, "{what}: {name}");
            }
            let parsed = spud_proto::strict::parse(&data, &spud_proto::strict::Limits::default()).unwrap();
            let honest = spud_proto::strict::parse(&good, &spud_proto::strict::Limits::default()).unwrap();
            assert_eq!(parsed.get("files"), honest.get("files"), "{what}");
        } else {
            assert!(entries(parent.path()).is_empty(), "{what}");
        }
    }
    // Only changes of a digit of the time can be accepted: "1000.0" has few.
    assert!(accepted <= 12, "{accepted}");
}

#[test]
fn a_manifest_that_lies_is_refused() {
    let honest = Honest::new();
    let good = String::from_utf8(std::fs::read(honest.path().join("manifest.json")).unwrap()).unwrap();
    let files = &good[good.find("\"files\":").unwrap()..];
    let files = &files[..files.find("}}").unwrap() + 2];
    let mut lies = vec![
        ("not json".to_owned(), "manifest".to_owned()),
        ("an array".to_owned(), "[]".to_owned()),
        ("repeated key".to_owned(), format!(r#"{{"created_at":1,"created_at":2,{files},"schema_version":1}}"#)),
        ("extra member".to_owned(), format!(r#"{{"created_at":1,"extra":1,{files},"schema_version":1}}"#)),
        ("no files".to_owned(), r#"{"created_at":1,"files":{},"schema_version":1}"#.to_owned()),
        ("extra file".to_owned(), good.replace("\"files\":{", "\"files\":{\"../x\":{\"sha256\":\"\",\"size\":1},")),
        ("deep".to_owned(), format!("{}1{}", "[".repeat(20_000), "]".repeat(20_000))),
        ("too large".to_owned(), format!("{good}{}", " ".repeat(65_537))),
    ];
    for version in ["0", "2", "3", "1.0", "\"1\"", "null"] {
        lies.push((format!("version {version}"), format!(r#"{{"created_at":1,{files},"schema_version":{version}}}"#)));
    }
    for time in ["-1", "-0.5", "1e999", "NaN", "Infinity", "\"1000\"", "null", "true"] {
        lies.push((format!("created_at {time}"), format!(r#"{{"created_at":{time},{files},"schema_version":1}}"#)));
    }
    for (what, text) in lies {
        let (_home, snap) = honest.copy();
        put(&snap.join("manifest.json"), text.as_bytes());
        refused(&snap, &honest.digest, &what);
    }
}

#[test]
fn links_pipes_loose_modes_and_extra_files_in_a_snapshot_are_refused_without_hanging() {
    let honest = Honest::new();
    for name in MEMBERS {
        for kind in ["symlink to a good copy", "dangling symlink", "fifo", "directory", "0644", "0640", "0666"] {
            let (home, snap) = honest.copy();
            let (p, elsewhere) = (snap.join(name), home.path().join("elsewhere"));
            std::fs::rename(&p, &elsewhere).unwrap();
            match kind {
                "symlink to a good copy" => symlink(&elsewhere, &p).unwrap(),
                "dangling symlink" => symlink(home.path().join("nothing"), &p).unwrap(),
                "fifo" => nix::unistd::mkfifo(&p, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap(),
                "directory" => std::fs::create_dir(&p).unwrap(),
                mode => {
                    std::fs::copy(&elsewhere, &p).unwrap();
                    chmod(&p, u32::from_str_radix(mode, 8).unwrap());
                }
            }
            let (what, digest) = (format!("{name}: {kind}"), honest.digest.clone());
            in_time(&what.clone(), move || refused(&snap, &digest, &what));
        }
    }
    let extras = [
        "extra", ".hidden", "queue.sqlite-wal", "queue.sqlite-journal", "queue.sqlite ", "QUEUE.SQLITE", "operator.sqlite",
        "manifest.json.bak", "archive-catalog.sqlite",
    ];
    for extra in extras {
        for directory in [false, true] {
            let (_home, snap) = honest.copy();
            let p = snap.join(extra);
            if directory { std::fs::create_dir(&p).unwrap() } else { put(&p, b"x") }
            refused(&snap, &honest.digest, &format!("extra {extra:?}, directory {directory}"));
        }
    }
    // The snapshot itself: loose, or a link.
    let (home, snap) = honest.copy();
    let link = home.path().join("link");
    symlink(&snap, &link).unwrap();
    refused(&link, &honest.digest, "the snapshot is a link");
    chmod(&snap, 0o755);
    refused(&snap, &honest.digest, "a loose snapshot");
}

#[test]
fn an_archive_swapped_for_another_good_one_fails_the_drill() {
    let honest = Honest::new();
    let source = dir();
    fixture(source.path());
    db(&source.path().join("queue.sqlite")).execute("UPDATE events SET attempts = 0", []).unwrap();
    let parent = dir();
    let raw = exported_at(source.path(), &at(1000.0)).unwrap();
    let other = bundle::receive_bundle(raw.as_slice(), parent.path(), "other", &Budget::default()).unwrap();
    // It is a whole, consistent archive in which the failures are gone: only the digest tells.
    archive::restore_snapshot(&other, parent.path(), "out", &Budget::default()).unwrap();
    assert!(!drill_passes(&other, &honest.digest));
}

// --- v1: the bundle on the wire --------------------------------------------------------------------

#[test]
fn a_bundle_cut_anywhere_is_refused_and_leaves_nothing() {
    let raw = exported();
    for cut in (0..raw.len()).step_by(7).chain(raw.len() - 12..raw.len()) {
        let parent = dir();
        assert!(bundle::receive_bundle(&raw[..cut], parent.path(), "snap", &Budget::default()).is_err(), "cut at {cut}");
        assert!(entries(parent.path()).is_empty(), "cut at {cut}");
    }
}

#[test]
fn a_bundle_with_one_changed_bit_is_refused_or_delivers_exactly_the_original() {
    let raw = exported();
    let home = dir();
    let honest = bundle::receive_bundle(raw.as_slice(), home.path(), "snap", &Budget::default()).unwrap();
    let mut accepted = Vec::new();
    for at in 0..raw.len() {
        let mut bad = raw.clone();
        bad[at] ^= 1 << (at % 8);
        let parent = dir();
        match bundle::receive_bundle(bad.as_slice(), parent.path(), "snap", &Budget::default()) {
            Ok(snap) => {
                for name in MEMBERS {
                    let (a, b) = (std::fs::read(snap.join(name)).unwrap(), std::fs::read(honest.join(name)).unwrap());
                    assert_eq!(a, b, "byte {at} changed {name}");
                }
                accepted.push(at);
            }
            Err(_) => assert!(entries(parent.path()).is_empty(), "byte {at}"),
        }
    }
    // What is accepted is gzip's own header (time, flags, system), or another spelling of the same
    // bytes (a repeat copied from a different equal place): an independent decoder, checksum and
    // all, reads exactly the original stream.
    let plain = |gz: &[u8]| -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(gz).read_to_end(&mut out)?;
        Ok(out)
    };
    let original = plain(&raw).unwrap();
    for at in &accepted {
        let mut bad = raw.clone();
        bad[*at] ^= 1 << (at % 8);
        assert!(plain(&bad).unwrap() == original, "byte {at}");
    }
    let trailer = raw.len() - 8;
    assert!(accepted.iter().all(|at| *at < trailer), "the checksum and the length are checked: {accepted:?}");
}

#[test]
fn anything_after_a_bundle_but_zeros_is_refused() {
    let raw = exported();
    for tail in [raw.clone(), b"x".to_vec(), vec![0xff; 4096]] {
        let parent = dir();
        let joined = [raw.clone(), tail].concat();
        assert!(bundle::receive_bundle(joined.as_slice(), parent.path(), "snap", &Budget::default()).is_err());
        assert!(entries(parent.path()).is_empty());
    }
}

// --- v2: objects ------------------------------------------------------------------------------------

/// Accepts every meaning: what is under test is the digests, names and files.
struct Lax;
impl ObjectVerifier for Lax {
    fn verify(&self, _: &Path, _: bool, _: &Budget) -> Result<()> {
        Ok(())
    }
}
impl SnapshotVerifier for Lax {
    fn verify_envelope(&self, _: &Path, _: &snapshot::Manifest, _: &Budget) -> Result<()> {
        Ok(())
    }
    fn verify(&self, _: &Path, _: &snapshot::Manifest, _: &Budget) -> Result<()> {
        Ok(())
    }
    fn verify_object(&self, _: &Path, _: &str, _: Option<&CasePart>, _: Option<&LedgerPart>, _: &Budget) -> Result<()> {
        Ok(())
    }
}
struct Fetch(Vec<u8>);
impl FetchObjects for Fetch {
    fn fetch(&mut self, _: bool, _: &str, _: &Budget) -> Result<Box<dyn Read>> {
        Ok(Box::new(std::io::Cursor::new(self.0.clone())))
    }
}
/// A v2 envelope of the fixture that names one sealed object.
fn envelope(part: &[u8]) -> Vec<u8> {
    let root = dir();
    fixture(root.path());
    db(&root.path().join("archive-catalog.sqlite")).execute_batch("CREATE TABLE segments(sha256 TEXT)").unwrap();
    let mut files = BTreeMap::new();
    let mut members = Vec::new();
    for name in ["queue.sqlite", "archive.sqlite", "ledger.sqlite", "archive-catalog.sqlite"] {
        let data = std::fs::read(root.path().join(name)).unwrap();
        files.insert(name.to_owned(), FileFact { size: data.len() as u64, sha256: sha256_hex(&data).to_string() });
        members.push((name, data));
    }
    let fact = CasePart { size: part.len() as u64, records: 1, content_digest: "a".repeat(64) };
    let manifest = snapshot::Manifest {
        schema_version: 2,
        created_at: 1000.into(),
        files,
        parts: [(sha256_hex(part).to_string(), fact)].into(),
        ledger_parts: None,
    };
    members.push(("manifest.json", manifest.encode().unwrap()));
    let mut gz = wire::gzip_writer(Vec::new());
    let mut tar = wire::TarWriter::new(&mut gz);
    for (name, data) in members {
        tar.append_bytes(name, &data, &Budget::default()).unwrap();
    }
    tar.finish().unwrap();
    gz.finish().unwrap()
}

#[test]
fn an_object_that_arrives_cut_changed_or_grown_is_never_cached_or_published() {
    let part = vec![7u8; 70_000];
    let raw = envelope(&part);
    let mut flipped = part.clone();
    flipped[69_999] ^= 1;
    for bad in [vec![], part[..1].to_vec(), part[..65_536].to_vec(), part[..69_999].to_vec(), flipped, [&part[..], b"x"].concat()]
    {
        let parent = dir();
        let got = snapshot::receive(raw.as_slice(), parent.path(), "snap", 2, &mut Fetch(bad.clone()), &Lax, &Budget::default());
        assert!(got.is_err(), "{} bytes", bad.len());
        assert!(!parent.path().join("snap").exists());
        assert!(entries(&parent.path().join(".case-objects")).is_empty());
        // The failure leaves nothing that stops the next, good, try.
        let good = snapshot::receive(raw.as_slice(), parent.path(), "snap", 2, &mut Fetch(part.clone()), &Lax, &Budget::default());
        snapshot::restore(&good.unwrap(), parent.path(), "out", &Lax, &Budget::default()).unwrap();
        assert!(entries(parent.path()).iter().all(|n| !n.contains("-stage-") && !n.starts_with(".backup-")));

        let cache = dir();
        let fact = FileFact { size: part.len() as u64, sha256: sha256_hex(&part).to_string() };
        assert!(cache_object(&mut bad.as_slice(), cache.path(), &fact, false, &Lax, &Budget::default()).is_err());
        assert!(entries(cache.path()).iter().all(|n| n == ".snapshot-cache.lock"), "{:?}", entries(cache.path()));
    }
}

#[test]
fn every_change_to_a_segmented_snapshot_is_refused() {
    let part = vec![7u8; 70_000];
    let home = dir();
    let honest =
        snapshot::receive(envelope(&part).as_slice(), home.path(), "snap", 2, &mut Fetch(part.clone()), &Lax, &Budget::default())
            .unwrap();
    let object = format!("archive-segments/{}.sqlite", sha256_hex(&part));
    type Damage = Box<dyn Fn(&Path)>;
    let mut damage: Vec<(String, Damage)> = Vec::new();
    let members = ["queue.sqlite", "archive.sqlite", "ledger.sqlite", "archive-segments/catalog.sqlite", object.as_str()];
    for name in members.into_iter().map(str::to_owned) {
        let add = |damage: &mut Vec<(String, Damage)>, what: &str, f: fn(&Path)| {
            let n = name.clone();
            damage.push((format!("{name}: {what}"), Box::new(move |s| f(&s.join(&n)))));
        };
        add(&mut damage, "missing", |p| std::fs::remove_file(p).unwrap());
        add(&mut damage, "cut", |p| {
            let d = std::fs::read(p).unwrap();
            put(p, &d[..d.len() - 1]);
        });
        add(&mut damage, "emptied", |p| put(p, b""));
        add(&mut damage, "grown", |p| {
            let mut d = std::fs::read(p).unwrap();
            d.push(0);
            put(p, &d);
        });
        for share in [0usize, 1, 2] {
            let n = name.clone();
            damage.push((format!("{name}: changed at {share}/2"), Box::new(move |s| {
                let p = s.join(&n);
                let mut d = std::fs::read(&p).unwrap();
                let at = (d.len() - 1) * share / 2;
                d[at] ^= 0x10;
                put(&p, &d);
            })));
        }
        add(&mut damage, "a link to a good copy", |p| {
            let away = p.ancestors().nth(if p.parent().unwrap().ends_with("archive-segments") { 3 } else { 2 }).unwrap().join("away");
            std::fs::rename(p, &away).unwrap();
            symlink(&away, p).unwrap();
        });
        add(&mut damage, "loose", |p| chmod(p, 0o644));
    }
    for extra in ["extra", "archive-segments/extra", "archive-segments/catalog.sqlite-journal", "ledger-segments"] {
        damage.push((format!("extra {extra}"), Box::new(move |s| put(&s.join(extra), b"x"))));
    }
    damage.push(("an object nobody named".into(), Box::new(|s| {
        put(&s.join(format!("archive-segments/{}.sqlite", "b".repeat(64))), b"x");
    })));
    damage.push(("segments are a link".into(), Box::new(|s| {
        let away = s.parent().unwrap().join("away");
        std::fs::rename(s.join("archive-segments"), &away).unwrap();
        symlink(&away, s.join("archive-segments")).unwrap();
    })));
    damage.push(("manifest cut".into(), Box::new(|s| {
        let d = std::fs::read(s.join("manifest.json")).unwrap();
        put(&s.join("manifest.json"), &d[..d.len() - 1]);
    })));
    damage.push(("manifest disowns the object".into(), Box::new(|s| {
        let mut m = snapshot::Manifest::parse(&std::fs::read(s.join("manifest.json")).unwrap()).unwrap();
        m.parts.clear();
        put(&s.join("manifest.json"), &m.encode().unwrap());
    })));
    for (what, apply) in damage {
        let copy = dir();
        let snap = copy.path().join("snap");
        copy_tree(&honest, &snap);
        apply(&snap);
        let before = inventory(&snap);
        let parent = dir();
        assert!(snapshot::restore(&snap, parent.path(), "out", &Lax, &Budget::default()).is_err(), "{what}");
        assert!(entries(parent.path()).is_empty(), "{what}");
        assert_eq!(inventory(&snap), before, "{what}");
    }
    snapshot::restore(&honest, home.path(), "out", &Lax, &Budget::default()).unwrap();
}

// --- the manager's own snapshot --------------------------------------------------------------------

struct Facts;
impl manager::ManagerVerifier for Facts {
    fn verify(&self, db: &mut Db, _: &Budget) -> Result<manager::ManagerFacts> {
        let n: i64 = db.query_row("SELECT count(*) FROM held", [], |r| r.get(0))?;
        Ok(manager::ManagerFacts {
            build: "1".repeat(64),
            schema_sha256: "2".repeat(64),
            checkpoint_sha256: format!("{n:064x}"),
        })
    }
}
/// A captured manager snapshot, `home/snap`.
fn manager_home() -> tempfile::TempDir {
    let source = dir();
    let q = db(&source.path().join("offline-queue.sqlite"));
    q.execute_batch("CREATE TABLE held(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO held VALUES(1,'one'),(2,'two');").unwrap();
    q.close().unwrap();
    put(&source.path().join("OFFLINE-ONLY"), manager::MARKER);
    let home = dir();
    manager::capture(source.path(), &home.path().join("snap"), &Facts, &Budget::default()).unwrap();
    home
}
fn manager_refused(snap: &Path, what: &str) {
    let before = inventory(snap);
    let parent = dir();
    let b = Budget::default();
    assert!(manager::verify(snap, &Facts, &b).is_err(), "{what}: verified");
    assert!(manager::restore(snap, &parent.path().join("out"), &Facts, &b).is_err(), "{what}: restored");
    let mut sent = Vec::new();
    assert!(manager::export(snap, &mut sent, &Facts, &b).is_err(), "{what}: exported");
    assert!(sent.is_empty(), "{what}: sent {} bytes", sent.len());
    assert!(entries(parent.path()).is_empty(), "{what}");
    assert_eq!(inventory(snap), before, "{what}");
}

#[test]
fn every_change_to_a_manager_snapshot_is_refused() {
    let home = manager_home();
    let honest = home.path().join("snap");
    manager::verify(&honest, &Facts, &Budget::default()).unwrap();
    let names = ["OFFLINE-ONLY", "offline-queue.sqlite", "manifest.json"];
    for name in names {
        let good = std::fs::read(honest.join(name)).unwrap();
        let points: Vec<usize> =
            if good.len() > 4096 { (0..100).chain((100..good.len()).step_by(97)).collect() } else { (0..good.len()).collect() };
        let copy = dir();
        let snap = copy.path().join("snap");
        copy_tree(&honest, &snap);
        for at in points {
            let mut bad = good.clone();
            bad[at] ^= 1 << (at % 8);
            put(&snap.join(name), &bad);
            manager_refused(&snap, &format!("{name} byte {at}"));
        }
        for cut in [0, 1, good.len() / 2, good.len() - 1] {
            put(&snap.join(name), &good[..cut]);
            manager_refused(&snap, &format!("{name} cut to {cut}"));
        }
        put(&snap.join(name), &good);
        for mode in [0o400, 0o644, 0o700] {
            chmod(&snap.join(name), mode);
            manager_refused(&snap, &format!("{name} mode {mode:o}"));
        }
        chmod(&snap.join(name), 0o600);
        std::fs::hard_link(snap.join(name), copy.path().join("second")).unwrap();
        manager_refused(&snap, &format!("{name} hard-linked"));
        std::fs::remove_file(snap.join(name)).unwrap();
        manager_refused(&snap, &format!("{name} missing"));
        symlink(copy.path().join("second"), snap.join(name)).unwrap();
        manager_refused(&snap, &format!("{name} is a link to a good copy"));
        std::fs::remove_file(snap.join(name)).unwrap();
        nix::unistd::mkfifo(&snap.join(name), nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let (s, what) = (snap.clone(), format!("{name} is a pipe"));
        in_time(&what.clone(), move || manager_refused(&s, &what));
    }
    for extra in ["extra", ".hidden", "offline-queue.sqlite-journal", "archive-segments"] {
        let copy = dir();
        let snap = copy.path().join("snap");
        copy_tree(&honest, &snap);
        if extra == "archive-segments" { std::fs::create_dir(snap.join(extra)).unwrap() } else { put(&snap.join(extra), b"x") }
        manager_refused(&snap, &format!("extra {extra}"));
    }
}

#[test]
fn a_manager_stream_cut_or_changed_anywhere_publishes_nothing() {
    let home = manager_home();
    let mut raw = Vec::new();
    manager::export(&home.path().join("snap"), &mut raw, &Facts, &Budget::default()).unwrap();
    let receive = |bytes: &[u8]| {
        let parent = dir();
        let got = manager::receive(&mut &*bytes, &parent.path().join("in"), &Facts, &Budget::default());
        if got.is_err() {
            assert!(entries(parent.path()).is_empty());
        }
        got.is_ok()
    };
    assert!(receive(&raw));
    for cut in (0..raw.len()).step_by(61).chain([raw.len() - 1]) {
        assert!(!receive(&raw[..cut]), "cut at {cut}");
    }
    for at in (0..1200).chain((1200..raw.len()).step_by(61)) {
        let mut bad = raw.clone();
        bad[at] ^= 1 << (at % 8);
        assert!(!receive(&bad), "byte {at}");
    }
    assert!(!receive(&[&raw[..], b"\0"].concat()));
    // A length that claims everything there is.
    let mut bad = raw.clone();
    let at = raw.windows(4).position(|w| w == b"-1\n\0").unwrap() + 3;
    bad[at..at + 4].fill(0xff);
    assert!(!receive(&bad));
}

// --- clocks that jump --------------------------------------------------------------------------------

const T: f64 = 1_800_000_000.0;

fn created_at(snap: &Path) -> f64 {
    let raw = std::fs::read(snap.join("manifest.json")).unwrap();
    let v = spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::default()).unwrap();
    v.get("created_at").and_then(Value::as_number).and_then(|n| n.to_f64_lossy()).unwrap()
}

#[test]
fn backups_taken_while_the_clock_jumps_keep_every_earlier_one_byte_for_byte() {
    let source = dir();
    fixture(source.path());
    let parent = dir();
    let mut kept: Vec<(PathBuf, Inventory)> = Vec::new();
    // Steady, back two hours, on a day, back again, and to the beginning of time.
    for (i, wall) in [T, T - 7200.0, T + 86_400.0, T + 60.0, 0.0].into_iter().enumerate() {
        db(&source.path().join("queue.sqlite")).execute("UPDATE events SET attempts = ?1", [i as i64]).unwrap();
        let b = at(wall);
        let raw = exported_at(source.path(), &b).unwrap();
        let snap = bundle::receive_bundle(raw.as_slice(), parent.path(), &format!("snap-{i}"), &b).unwrap();
        assert_eq!(created_at(&snap), wall, "the time says what the clock said");
        kept.push((snap.clone(), inventory(&snap)));
        // Whatever time it claims to be, a name already taken is never replaced.
        for (j, _) in kept.iter().enumerate() {
            let again = bundle::receive_bundle(raw.as_slice(), parent.path(), &format!("snap-{j}"), &b);
            assert_eq!(again.unwrap_err().code(), "snapshot_exists");
        }
        for (path, as_taken) in &kept {
            assert_eq!(&inventory(path), as_taken);
        }
    }
    assert_eq!(entries(parent.path()), ["snap-0", "snap-1", "snap-2", "snap-3", "snap-4"]);
    // Each one still gives back its own state, whichever way the clock stands now.
    for wall in [T - 7200.0, T + 86_400.0, 0.0] {
        let out = dir();
        for (i, (snap, _)) in kept.iter().enumerate() {
            let restored = archive::restore_snapshot(snap, out.path(), &format!("r-{i}"), &at(wall)).unwrap();
            let q = DbPath::new(restored.join("queue.sqlite")).unwrap();
            let q = spud_store::open_ro(&q, &OpenOptions::read_only()).unwrap();
            assert_eq!(q.query_row("SELECT attempts FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), i as i64);
        }
    }
}

#[test]
fn a_clock_that_cannot_be_right_makes_no_backup_and_harms_none() {
    let source = dir();
    fixture(source.path());
    let before = inventory(source.path());
    for wall in [-1.0, -7200.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(exported_at(source.path(), &at(wall)).unwrap_err().code(), "invalid_manifest_time", "{wall}");
        assert_eq!(inventory(source.path()), before);
    }
    // A drill at such a clock still drills, and claims no time.
    let honest = Honest::new();
    for wall in [-1.0, 0.0, f64::NAN, f64::INFINITY, 1e18] {
        let scratch = dir();
        let mut request = DrillRequest::new(honest.digest.clone());
        request.clock_qualified = true;
        let target = scratch.path().join("d");
        let report = run_disposable_restore_drill(DrillSource::Snapshot(&honest.path()), &target, &request, &at(wall)).unwrap();
        assert!(report.failure().is_none());
        assert_eq!(report.drilled_at(), None, "{wall}");
    }
}

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

fn digest(n: u64) -> Sha256Hex {
    Sha256Hex::parse(&format!("{n:064x}")).unwrap()
}
/// A verified recovery point whose job and check said it was `at`.
fn point(n: u64, at: i64) -> PointEvidence {
    PointEvidence {
        vault: digest(0xa1),
        archive: Some(digest(n)),
        outcome: Outcome::Passed,
        written_at: Some(at),
        hold: Hold::None,
        verification: Some(VerificationEvidence {
            archive: digest(n),
            independent: Answer::Yes,
            outcome: Outcome::Passed,
            at: Some(at),
        }),
        restore: None,
    }
}
fn posture(points: &[PointEvidence], clock: EvaluationClock) -> TargetPosture {
    let vault = VaultEvidence {
        vault: digest(0xa1),
        writable_by_target: Answer::No,
        shares_root_key: Answer::No,
        distinct_custody: Answer::Yes,
    };
    let evidence = BackupEvidence {
        schema: EVIDENCE_SCHEMA.into(),
        targets: vec![TargetEvidence { target: digest(1), vaults: vec![vault], points: points.to_vec() }],
    };
    let ages = MaxAges { backup: 2 * DAY, verification: 14 * DAY, restore: 90 * DAY };
    evaluate(&evidence, ages, clock).unwrap().targets()[0].clone()
}
fn named(r: &Option<spud_backup::posture::PointReference>) -> Option<Sha256Hex> {
    r.as_ref().and_then(|r| r.archive.clone())
}

#[test]
fn a_clock_jump_never_drops_a_recovery_point_or_calls_a_future_one_current() {
    // Taken an hour ago, a minute ago, and while the clock was a day ahead.
    let points = [point(1, NOW - 3600), point(2, NOW - 60), point(3, NOW + DAY)];
    for (what, clock) in [
        ("steady", EvaluationClock::Qualified(NOW)),
        ("back two hours", EvaluationClock::Qualified(NOW - 7200)),
        ("on a day", EvaluationClock::Qualified(NOW + DAY)),
        ("the beginning of time", EvaluationClock::Qualified(0)),
        ("far ahead", EvaluationClock::Qualified(NOW + 20 * 365 * DAY)),
        ("not known", EvaluationClock::Unqualified),
    ] {
        let t = posture(&points, clock);
        // All listed, newest first by the times recorded, whatever the clock says now.
        let listed: Vec<_> = t.points.iter().map(|p| p.evidence.archive.clone().unwrap()).collect();
        assert_eq!(listed, [digest(3), digest(2), digest(1)], "{what}");
        assert_eq!(named(&t.latest), Some(digest(3)), "{what}");
        // Nothing dated ahead of the clock, or beyond its age, counts as verified now.
        for p in &t.points {
            let written = p.evidence.written_at.unwrap();
            let current = match clock {
                EvaluationClock::Qualified(now) => written <= now + 30 && now - written <= 2 * DAY,
                EvaluationClock::Unqualified => false,
            };
            assert_eq!(p.status == PostureState::IntegrityVerified, current, "{what}: {written}");
            assert!(p.assurance <= Assurance::IntegrityVerified);
        }
    }
    // At the true time the future one is shown as undecided, and an earlier one to fall back on is
    // still named with the fact that the newest is not it.
    let t = posture(&points, EvaluationClock::Qualified(NOW));
    assert_eq!(t.latest_status, PostureState::Unknown);
    assert_eq!(named(&t.last_verified_recovery_point), Some(digest(2)));
    assert!(t.findings.contains(&Finding::LatestUnverifiedPriorPointPreserved));
    // The clock went back before any of them: none is current and none is gone.
    let t = posture(&points, EvaluationClock::Qualified(NOW - 7200));
    assert_eq!((t.latest_status, t.points.len()), (PostureState::Unknown, 3));
}

#[test]
fn a_flood_of_recovery_points_is_refused_whole_never_cut_to_fit() {
    let vault = VaultEvidence {
        vault: digest(0xa1),
        writable_by_target: Answer::No,
        shares_root_key: Answer::No,
        distinct_custody: Answer::Yes,
    };
    let many = |n: u64| BackupEvidence {
        schema: EVIDENCE_SCHEMA.into(),
        targets: vec![TargetEvidence {
            target: digest(1),
            vaults: vec![vault.clone()],
            points: (1..=n).map(|i| point(i, NOW - i as i64)).collect(),
        }],
    };
    let ages = MaxAges { backup: DAY, verification: DAY, restore: DAY };
    let sixteen = evaluate(&many(16), ages, EvaluationClock::Qualified(NOW)).unwrap();
    assert_eq!(sixteen.targets()[0].points.len(), 16);
    assert_eq!(evaluate(&many(17), ages, EvaluationClock::Qualified(NOW)).unwrap_err().code(), "posture_point_limit");
    // Nor can a second record of one archive hide a failed check of the first.
    let mut twice = many(1);
    let mut failed = point(1, NOW - 1);
    failed.verification.as_mut().unwrap().outcome = Outcome::Failed;
    twice.targets[0].points.push(failed);
    assert_eq!(evaluate(&twice, ages, EvaluationClock::Qualified(NOW)).unwrap_err().code(), "posture_duplicate_point");
}

#[test]
fn a_full_disk_while_exporting_is_an_error_not_a_short_backup() {
    /// Takes `room` bytes, then says the disk is full.
    struct Full {
        room: usize,
    }
    impl Write for Full {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.room);
            self.room -= n;
            if n == 0 { Err(std::io::Error::from_raw_os_error(28)) } else { Ok(n) }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let source = dir();
    fixture(source.path());
    let before = inventory(source.path());
    let whole = exported_at(source.path(), &at(T)).unwrap().len();
    for room in (0..whole).step_by(37).chain([whole - 1]) {
        let temp = dir();
        let out = Full { room };
        assert!(export::export_snapshot(out, source.path(), temp.path(), None, &at(T)).is_err(), "room for {room}");
        assert!(entries(temp.path()).is_empty());
    }
    assert_eq!(inventory(source.path()), before);
    // A manager snapshot likewise.
    let home = manager_home();
    let mut raw = Vec::new();
    manager::export(&home.path().join("snap"), &mut raw, &Facts, &Budget::default()).unwrap();
    for room in (0..raw.len()).step_by(997) {
        assert!(manager::export(&home.path().join("snap"), &mut Full { room }, &Facts, &Budget::default()).is_err());
    }
}
