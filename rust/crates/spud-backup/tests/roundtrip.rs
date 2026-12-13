#![forbid(unsafe_code)]
use spud_backup::{Budget, archive, bundle, export, verify, wire};
use spud_store::{DbPath, OpenOptions};
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};
fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn db(path: &Path) -> spud_store::Db {
    spud_store::open_rw(&DbPath::new(path).unwrap(), &OpenOptions::python_shared()).unwrap()
}
fn fixture(root: &Path) {
    let q = db(&root.join("queue.sqlite"));
    q.execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,state TEXT,attempts INTEGER,result TEXT,created REAL,updated REAL);CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT,archived REAL);").unwrap();
    let e = spud_proto::Value::Object(spud_proto::map_of([("event_id", "fixture-one"), ("detector_severity", "high")]));
    let body = spud_proto::canonical::to_string(&e);
    let digest = spud_proto::digest::digest_value(&e);
    q.execute(
        "INSERT INTO events VALUES('fixture-one',?1,?2,'incomplete',3,NULL,1000,1000)",
        rusqlite::params![body, digest.as_str()],
    )
    .unwrap();
    let l = db(&root.join("ledger.sqlite"));
    l.execute_batch("CREATE TABLE entries(seq INTEGER PRIMARY KEY,kind TEXT,body TEXT,previous TEXT,hash TEXT);CREATE TABLE ledger_head(id INTEGER PRIMARY KEY,seq INTEGER,hash TEXT);CREATE TABLE ledger_parts(phase TEXT);").unwrap();
    let previous = spud_proto::Sha256Hex::zero();
    let value = spud_proto::Value::from("retained failure");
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
#[test]
fn test_receive_and_restore_have_independent_inodes_and_preserve_failures() {
    let source = dir();
    fixture(source.path());
    let temp = dir();
    let parent = dir();
    let b = Budget::default();
    let mut bytes = Vec::new();
    export::export_snapshot(&mut bytes, source.path(), temp.path(), None, &b).unwrap();
    let snap = bundle::receive_bundle(bytes.as_slice(), parent.path(), "snapshot", &b).unwrap();
    let restored = archive::restore_snapshot(&snap, parent.path(), "restore", &b).unwrap();
    for name in ["queue.sqlite", "ledger.sqlite", "archive.sqlite"] {
        let a = std::fs::symlink_metadata(source.path().join(name)).unwrap();
        let s = std::fs::symlink_metadata(snap.join(name)).unwrap();
        let r = std::fs::symlink_metadata(restored.join(name)).unwrap();
        assert_ne!((a.dev(), a.ino()), (s.dev(), s.ino()));
        assert_ne!((s.dev(), s.ino()), (r.dev(), r.ino()));
        assert_eq!(r.nlink(), 1);
    }
    let ro =
        spud_store::open_ro(&DbPath::new(restored.join("queue.sqlite")).unwrap(), &OpenOptions::read_only()).unwrap();
    assert_eq!(ro.query_row("SELECT attempts FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 3);
    assert!(ro.execute("DELETE FROM events", []).is_err());
    drop(ro);
    assert_eq!(
        bundle::receive_bundle(bytes.as_slice(), parent.path(), "snapshot", &b).unwrap_err().code(),
        "snapshot_exists"
    );
    let mut damaged = bytes.clone();
    let len = damaged.len();
    damaged[len - 8] ^= 1;
    assert!(bundle::receive_bundle(damaged.as_slice(), parent.path(), "damaged", &b).is_err());
    assert!(!parent.path().join("damaged").exists());
    let l = db(&restored.join("ledger.sqlite"));
    l.execute("UPDATE entries SET body='null'", []).unwrap();
    drop(l);
    assert!(verify::snapshot(&restored, false, &b).is_err());
}
#[test]
fn test_corrupt_digest_missing_reference_and_segmented_export_refused() {
    let source = dir();
    fixture(source.path());
    let b = Budget::default();
    let q = db(&source.path().join("queue.sqlite"));
    q.execute("UPDATE events SET body_digest='bad'", []).unwrap();
    drop(q);
    assert_eq!(verify::snapshot(source.path(), false, &b).unwrap_err().code(), "queue_evidence_integrity");
    let source = dir();
    fixture(source.path());
    let q = db(&source.path().join("queue.sqlite"));
    q.execute("INSERT INTO archived_events VALUES('missing','bad',1000)", []).unwrap();
    drop(q);
    assert_eq!(verify::snapshot(source.path(), false, &b).unwrap_err().code(), "archived_evidence_integrity");
    std::fs::create_dir(source.path().join("archive-segments")).unwrap();
    let t = dir();
    assert_eq!(
        export::export_snapshot(Vec::new(), source.path(), t.path(), None, &b).unwrap_err().code(),
        "segmented_backup_not_supported"
    );
}
#[test]
fn test_cache_requires_digest_and_semantics_before_publish() {
    struct V;
    impl spud_backup::incremental::ObjectVerifier for V {
        fn verify(&self, p: &Path, _: bool, b: &Budget) -> Result<(), spud_backup::BackupError> {
            verify::database(p, b)
        }
    }
    let cache = dir();
    let bytes = b"not sqlite";
    let fact =
        spud_backup::FileFact { size: bytes.len() as u64, sha256: spud_proto::digest::sha256_hex(bytes).to_string() };
    let b = Budget::default();
    assert!(spud_backup::incremental::cache_object(&mut bytes.as_slice(), cache.path(), &fact, false, &V, &b).is_err());
    assert!(!cache.path().join(format!("{}.sqlite", fact.sha256)).exists());
    let bad = spud_backup::FileFact { sha256: "0".repeat(64), ..fact };
    assert!(spud_backup::incremental::cache_object(&mut bytes.as_slice(), cache.path(), &bad, false, &V, &b).is_err());
}
struct Verifier;
impl spud_backup::snapshot::SnapshotVerifier for Verifier {
    fn verify_envelope(
        &self,
        stage: &Path,
        m: &spud_backup::snapshot::Manifest,
        b: &Budget,
    ) -> Result<(), spud_backup::BackupError> {
        // This fixture adapter supports only unsegmented stores. It refuses rather
        // than pretending to verify a case catalog or a ledger prefix.
        if !m.parts.is_empty() || m.ledger_parts.as_ref().is_some_and(|p| !p.is_empty()) {
            return Err(spud_backup::BackupError::rejected("fixture_segments_unsupported"));
        }
        verify::snapshot(stage, false, b)
    }
    fn verify(
        &self,
        stage: &Path,
        m: &spud_backup::snapshot::Manifest,
        b: &Budget,
    ) -> Result<(), spud_backup::BackupError> {
        self.verify_envelope(stage, m, b)
    }
    fn verify_object(
        &self,
        _: &Path,
        _: &str,
        _: Option<&spud_backup::snapshot::CasePart>,
        _: Option<&spud_backup::snapshot::LedgerPart>,
        _: &Budget,
    ) -> Result<(), spud_backup::BackupError> {
        Err(spud_backup::BackupError::rejected("fixture_segments_unsupported"))
    }
}
struct NoFetch;
impl spud_backup::snapshot::FetchObjects for NoFetch {
    fn fetch(&mut self, _: bool, _: &str, _: &Budget) -> Result<Box<dyn std::io::Read>, spud_backup::BackupError> {
        panic!("unsegmented fixture must never fetch objects")
    }
}
#[test]
fn test_incremental_envelope_restore_and_downgrade_refusal() {
    let source = dir();
    fixture(source.path());
    // Use the actual ledger catalog shape, including the empty-prefix case.
    let l = db(&source.path().join("ledger.sqlite"));
    l.execute_batch("DROP TABLE ledger_parts;CREATE TABLE ledger_parts(sha256 TEXT PRIMARY KEY,bytes INTEGER,records INTEGER,first_seq INTEGER,last_seq INTEGER,previous TEXT,final_hash TEXT,sealed_at REAL)").unwrap();
    drop(l);
    let temporary = dir();
    let parent = dir();
    let b = Budget::default();
    let mut bytes = Vec::new();
    let m = spud_backup::snapshot::export(&mut bytes, source.path(), temporary.path(), None, 3, &Verifier, &b).unwrap();
    assert_eq!(m.schema_version, 3);
    let snapshot =
        spud_backup::snapshot::receive(bytes.as_slice(), parent.path(), "v3", 3, &mut NoFetch, &Verifier, &b).unwrap();
    let restored = spud_backup::snapshot::restore(&snapshot, parent.path(), "restored-v3", &Verifier, &b).unwrap();
    verify::snapshot(&restored, false, &b).unwrap();
    let a = std::fs::symlink_metadata(snapshot.join("queue.sqlite")).unwrap();
    let r = std::fs::symlink_metadata(restored.join("queue.sqlite")).unwrap();
    assert_ne!((a.dev(), a.ino()), (r.dev(), r.ino()));
    assert_eq!(
        spud_backup::snapshot::receive(bytes.as_slice(), parent.path(), "downgrade", 2, &mut NoFetch, &Verifier, &b)
            .unwrap_err()
            .code(),
        "snapshot_protocol_downgrade"
    );
    assert!(!parent.path().join("downgrade").exists());
}
#[test]
fn test_manifest_limits_ledger_continuity_and_unknown_members() {
    use spud_backup::snapshot::{LedgerPart, Manifest};
    let b = Budget::default();
    let root = dir();
    fixture(root.path());
    let l = db(&root.path().join("ledger.sqlite"));
    l.execute_batch("DROP TABLE ledger_parts").unwrap();
    drop(l);
    let stage = dir();
    let mut m = spud_backup::snapshot::capture(root.path(), stage.path(), None, 3, &b).unwrap();
    let p = LedgerPart {
        size: 4096,
        records: 1,
        first_seq: 2,
        last_seq: 2,
        previous: "0".repeat(64),
        final_hash: "a".repeat(64),
    };
    m.ledger_parts.as_mut().unwrap().insert("b".repeat(64), p);
    assert_eq!(m.validate().unwrap_err().code(), "snapshot_ledger_continuity");
    m.ledger_parts.as_mut().unwrap().clear();
    let raw = m.encode().unwrap();
    assert!(Manifest::parse(&raw).is_ok());
    let mut v = spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::IMPORT).unwrap();
    v.as_object_mut().unwrap().insert("unknown".into(), true.into());
    assert!(Manifest::parse(&spud_proto::canonical::to_vec(&v)).is_err());
}
#[test]
fn external_writer_probe() {
    let Some(path) = std::env::var_os("SPUD_BACKUP_FIXTURE_LOCK") else { return };
    let db = spud_store::open_rw(
        &DbPath::new(Path::new(&path)).unwrap(),
        &OpenOptions { busy_timeout: std::time::Duration::ZERO, ..OpenOptions::python_shared() },
    )
    .unwrap();
    if db.execute_batch("BEGIN IMMEDIATE").is_ok() {
        db.execute_batch("ROLLBACK").unwrap();
        println!("PROBE=acquired");
    } else {
        println!("PROBE=blocked");
    }
}
fn blocked(path: &Path) -> bool {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("SPUD_BACKUP_FIXTURE_LOCK", path)
        .args(["external_writer_probe", "--exact", "--nocapture"])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().contains("PROBE=blocked")
}
#[test]
fn online_snapshot_preserves_existing_source_write_lock() {
    let root = dir();
    fixture(root.path());
    let path = root.path().join("queue.sqlite");
    let q = db(&path);
    q.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(blocked(&path));
    let temporary = dir();
    export::export_snapshot(Vec::new(), root.path(), temporary.path(), None, &Budget::default()).unwrap();
    assert!(blocked(&path));
    q.execute_batch("ROLLBACK").unwrap();
    assert!(!blocked(&path));
}
/// Ported from test_archive_backup.py::test_corrupt_cache_is_refused_without_overwrite_or_refetch.
#[test]
fn test_corrupt_cache_is_refused_without_overwrite_or_refetch() {
    struct V;
    impl spud_backup::incremental::ObjectVerifier for V {
        fn verify(&self, p: &Path, _: bool, b: &Budget) -> Result<(), spud_backup::BackupError> {
            verify::database(p, b)
        }
    }
    struct NeverRead;
    impl std::io::Read for NeverRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("cache hit must not refetch")
        }
    }
    let root = dir();
    let path = root.path().join("object.sqlite");
    let source = db(&path);
    source.execute_batch("CREATE TABLE fixture(value INTEGER);INSERT INTO fixture VALUES(1)").unwrap();
    drop(source);
    let bytes =
        spud_store::fs::read_private_file_bounded(&path, 65536, spud_store::fs::ModeRule::ExactlyOwnerRw).unwrap();
    let fact =
        spud_backup::FileFact { size: bytes.len() as u64, sha256: spud_proto::digest::sha256_hex(&bytes).to_string() };
    let cache = dir();
    let b = Budget::default();
    let target =
        spud_backup::incremental::cache_object(&mut bytes.as_slice(), cache.path(), &fact, false, &V, &b).unwrap();
    assert_eq!(
        spud_backup::incremental::cache_object(&mut NeverRead, cache.path(), &fact, false, &V, &b).unwrap(),
        target
    );
    let changed = db(&target);
    changed.execute("UPDATE fixture SET value=2", []).unwrap();
    drop(changed);
    assert_eq!(
        spud_backup::incremental::cache_object(&mut NeverRead, cache.path(), &fact, false, &V, &b).unwrap_err().code(),
        "snapshot_object_integrity"
    );
    assert!(target.exists());
}

// ---------------------------------------------------------------------------
// Wave 6T regression and boundary tests (2026-12-09).
// ---------------------------------------------------------------------------

/// Every entry of a tree: name -> (mode, size, ino, mtime_ns, ctime_ns, sha256 of a file).
fn fingerprint(root: &Path) -> std::collections::BTreeMap<String, (u32, u64, u64, i128, i128, String)> {
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            let sha = if m.is_file() {
                spud_proto::digest::sha256_hex(&std::fs::read(&p).unwrap()).to_string()
            } else {
                String::new()
            };
            if m.is_dir() {
                stack.push(p.clone());
            }
            let ns = |s: i64, n: i64| i128::from(s) * 1_000_000_000 + i128::from(n);
            out.insert(
                p.strip_prefix(root).unwrap().to_string_lossy().into_owned(),
                (m.mode(), m.size(), m.ino(), ns(m.mtime(), m.mtime_nsec()), ns(m.ctime(), m.ctime_nsec()), sha),
            );
        }
    }
    out
}
fn entries(p: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}
/// The (name, bytes) members of an exported v1 bundle, in order.
fn members(raw: &[u8]) -> Vec<(String, Vec<u8>)> {
    let limits = wire::StackLimits { input: 1 << 30, output: 1 << 30, input_code: "in", output_code: "out" };
    let mut tar = wire::read_stack(raw, limits, None).unwrap();
    let mut out = Vec::new();
    while let Some(h) = tar.next_member().unwrap() {
        let mut data = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = tar.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
        }
        out.push((h.name_str().unwrap().to_owned(), data));
    }
    tar.drain_trailer("trailer").unwrap();
    out
}
/// One crafted tar member: its header block and its data.
type Member = ([u8; wire::BLOCK], Vec<u8>);
/// A raw USTAR stream: each member is (header, data); end blocks appended, then `tail`.
fn raw_bundle(parts: Vec<Member>, tail: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut plain = Vec::new();
    for (h, data) in parts {
        plain.extend_from_slice(&h);
        plain.extend_from_slice(&data);
        plain.resize(plain.len().div_ceil(wire::BLOCK) * wire::BLOCK, 0);
    }
    plain.extend_from_slice(&[0u8; 2 * wire::BLOCK]);
    plain.extend_from_slice(tail);
    let mut gz = wire::gzip_writer(Vec::new());
    gz.write_all(&plain).unwrap();
    gz.finish().unwrap()
}
/// A USTAR header with a chosen type flag and prefix, checksum recomputed.
fn header(name: &str, size: u64, typeflag: u8, prefix: &[u8]) -> [u8; wire::BLOCK] {
    let mut h = wire::ustar_header(name, size).unwrap();
    h[156] = typeflag;
    h[345..345 + prefix.len()].copy_from_slice(prefix);
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}
fn exported(root: &Path) -> Vec<u8> {
    let temp = dir();
    let mut bytes = Vec::new();
    export::export_snapshot(&mut bytes, root, temp.path(), None, &Budget::default()).unwrap();
    assert!(entries(temp.path()).is_empty(), "export left staging behind");
    bytes
}

#[test]
fn bundle_refuses_traversal_links_devices_duplicates_unknown_and_oversize_members() {
    let source = dir();
    fixture(source.path());
    let good = members(&exported(source.path()));
    let b = Budget::default();
    let parent = dir();
    let regular = |name: &str, data: &[u8]| (header(name, data.len() as u64, b'0', b""), data.to_vec());
    let manifest = good.iter().find(|(n, _)| n == "manifest.json").unwrap().1.clone();
    let cases: Vec<(&str, Vec<Member>)> = vec![
        ("dotdot", vec![regular("../queue.sqlite", b"x")]),
        ("absolute", vec![regular("/queue.sqlite", b"x")]),
        ("prefix", vec![(header("queue.sqlite", 1, b'0', b"sub"), b"x".to_vec())]),
        ("prefix-dotdot", vec![(header("queue.sqlite", 1, b'0', b".."), b"x".to_vec())]),
        ("hardlink", vec![(header("queue.sqlite", 0, b'1', b""), Vec::new())]),
        ("symlink", vec![(header("queue.sqlite", 0, b'2', b""), Vec::new())]),
        ("chardev", vec![(header("queue.sqlite", 0, b'3', b""), Vec::new())]),
        ("blockdev", vec![(header("queue.sqlite", 0, b'4', b""), Vec::new())]),
        ("directory", vec![(header("queue.sqlite", 0, b'5', b""), Vec::new())]),
        ("fifo", vec![(header("queue.sqlite", 0, b'6', b""), Vec::new())]),
        ("contiguous", vec![(header("queue.sqlite", 1, b'7', b""), b"x".to_vec())]),
        ("unknown", vec![regular("evil.sqlite", b"x")]),
        ("duplicate", vec![regular("manifest.json", &manifest), regular("manifest.json", &manifest)]),
        // Declared size over the member cap is refused from the header alone (no data follows).
        ("oversize-queue", vec![(header("queue.sqlite", 32 * 1024 * 1024 + 1, b'0', b""), Vec::new())]),
        ("oversize-manifest", vec![(header("manifest.json", 65537, b'0', b""), Vec::new())]),
    ];
    for (label, parts) in cases {
        let raw = raw_bundle(parts, &[]);
        let err = bundle::receive_bundle(raw.as_slice(), parent.path(), "dest", &b).unwrap_err();
        assert_eq!(err.code(), "invalid_bundle_member", "{label}");
        assert!(entries(parent.path()).is_empty(), "{label}: left {:?}", entries(parent.path()));
    }
    // PAX/GNU metadata pseudo-members are refused before any name is considered.
    for flag in *b"xgLK" {
        let raw = raw_bundle(vec![(header("queue.sqlite", 0, flag, b""), Vec::new())], &[]);
        let err = bundle::receive_bundle(raw.as_slice(), parent.path(), "dest", &b).unwrap_err();
        assert_eq!(err.code(), "tar_metadata_not_allowed");
        assert!(entries(parent.path()).is_empty());
    }
    // Every valid member but one: incomplete.
    let without_ledger: Vec<_> =
        good.iter().filter(|(n, _)| n != "ledger.sqlite").map(|(n, d)| regular(n, d)).collect();
    let raw = raw_bundle(without_ledger, &[]);
    assert_eq!(
        bundle::receive_bundle(raw.as_slice(), parent.path(), "dest", &b).unwrap_err().code(),
        "missing_bundle_member"
    );
    // Non-zero bytes after the end-of-archive blocks.
    let all: Vec<_> = good.iter().map(|(n, d)| regular(n, d)).collect();
    let raw = raw_bundle(all.clone(), b"\x01");
    assert_eq!(
        bundle::receive_bundle(raw.as_slice(), parent.path(), "dest", &b).unwrap_err().code(),
        "invalid_bundle_trailer"
    );
    // A second gzip member after a complete bundle.
    let raw = raw_bundle(all.clone(), &[]);
    let mut twice = raw.clone();
    twice.extend_from_slice(&raw);
    assert_eq!(
        bundle::receive_bundle(twice.as_slice(), parent.path(), "dest", &b).unwrap_err().code(),
        "gzip_trailing_data"
    );
    assert!(entries(parent.path()).is_empty());
    // The same members, rebuilt honestly, are accepted.
    bundle::receive_bundle(raw.as_slice(), parent.path(), "dest", &b).unwrap();
    assert_eq!(entries(parent.path()), vec!["dest".to_owned()]);
}

#[test]
fn tampered_manifest_digest_is_refused_before_anything_is_published() {
    let source = dir();
    fixture(source.path());
    let good = members(&exported(source.path()));
    let b = Budget::default();
    let parent = dir();
    let regular = |name: &str, data: &[u8]| (header(name, data.len() as u64, b'0', b""), data.to_vec());
    // Rewrite the manifest's queue digest to another well-formed digest.
    let rebuilt: Vec<_> = good
        .iter()
        .map(|(n, d)| {
            if n != "manifest.json" {
                return regular(n, d);
            }
            let mut v = spud_proto::strict::parse(d, &spud_proto::strict::Limits::IMPORT).unwrap();
            let files = v.as_object_mut().unwrap().get_mut("files").unwrap().as_object_mut().unwrap();
            let q = files.get_mut("queue.sqlite").unwrap().as_object_mut().unwrap();
            q.insert("sha256".into(), "0".repeat(64).into());
            regular(n, &spud_proto::canonical::to_vec(&v))
        })
        .collect();
    let raw = raw_bundle(rebuilt, &[]);
    assert_eq!(
        bundle::receive_bundle(raw.as_slice(), parent.path(), "dest", &b).unwrap_err().code(),
        "manifest_file_mismatch"
    );
    assert!(entries(parent.path()).is_empty());
    // A changed queue byte with the original manifest is refused the same way.
    let flipped: Vec<_> = good
        .iter()
        .map(|(n, d)| {
            let mut d = d.clone();
            if n == "queue.sqlite" {
                let last = d.len() - 1;
                d[last] ^= 1;
            }
            regular(n, &d)
        })
        .collect();
    let raw = raw_bundle(flipped, &[]);
    assert_eq!(
        bundle::receive_bundle(raw.as_slice(), parent.path(), "dest", &b).unwrap_err().code(),
        "manifest_file_mismatch"
    );
    assert!(entries(parent.path()).is_empty());
}

#[test]
fn restore_refuses_tampered_incomplete_or_self_nested_snapshots_without_writing() {
    let source = dir();
    fixture(source.path());
    let bytes = exported(source.path());
    let b = Budget::default();
    let parent = dir();
    let snap = bundle::receive_bundle(bytes.as_slice(), parent.path(), "snap", &b).unwrap();
    let before = fingerprint(&snap);
    // Restoring into the snapshot itself would add a stage and a result to it.
    assert_eq!(
        archive::restore_snapshot(&snap, &snap, "inside", &b).unwrap_err().code(),
        "restore_destination_inside_snapshot"
    );
    assert_eq!(fingerprint(&snap), before);
    // A tampered queue copy (same size, owner, mode) is refused; nothing is published or left.
    let tampered_parent = dir();
    let tampered = bundle::receive_bundle(bytes.as_slice(), tampered_parent.path(), "snap", &b).unwrap();
    let q = tampered.join("queue.sqlite");
    let mut raw = std::fs::read(&q).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    std::fs::write(&q, &raw).unwrap();
    assert_eq!(
        archive::restore_snapshot(&tampered, tampered_parent.path(), "out", &b).unwrap_err().code(),
        "manifest_file_mismatch"
    );
    assert_eq!(entries(tampered_parent.path()), vec!["snap".to_owned()]);
    // A snapshot missing a required store (and its manifest entry) is refused by name first.
    let missing_parent = dir();
    let missing = bundle::receive_bundle(bytes.as_slice(), missing_parent.path(), "snap", &b).unwrap();
    std::fs::remove_file(missing.join("ledger.sqlite")).unwrap();
    assert_eq!(
        archive::restore_snapshot(&missing, missing_parent.path(), "out", &b).unwrap_err().code(),
        "missing_bundle_member"
    );
    assert_eq!(entries(missing_parent.path()), vec!["snap".to_owned()]);
    // The untouched snapshot still restores.
    archive::restore_snapshot(&snap, parent.path(), "out", &b).unwrap();
    assert_eq!(fingerprint(&snap), before);
}

#[test]
fn incremental_restore_refuses_a_destination_inside_the_snapshot() {
    let source = dir();
    fixture(source.path());
    let l = db(&source.path().join("ledger.sqlite"));
    l.execute_batch("DROP TABLE ledger_parts").unwrap();
    drop(l);
    let temporary = dir();
    let parent = dir();
    let b = Budget::default();
    let mut bytes = Vec::new();
    spud_backup::snapshot::export(&mut bytes, source.path(), temporary.path(), None, 2, &Verifier, &b).unwrap();
    let snap =
        spud_backup::snapshot::receive(bytes.as_slice(), parent.path(), "v2", 2, &mut NoFetch, &Verifier, &b).unwrap();
    let before = fingerprint(&snap);
    assert_eq!(
        spud_backup::snapshot::restore(&snap, &snap, "inside", &Verifier, &b).unwrap_err().code(),
        "restore_destination_inside_snapshot"
    );
    // Before the fix this restore succeeded and left `inside` in the snapshot,
    // which then refused every later restore as an unreferenced member.
    assert_eq!(fingerprint(&snap), before);
    spud_backup::snapshot::restore(&snap, parent.path(), "out", &Verifier, &b).unwrap();
}

#[test]
fn duplicate_archive_markers_cannot_mask_a_missing_marker() {
    let root = dir();
    fixture(root.path());
    // Two cold events with valid digests.
    let cold = db(&root.path().join("archive.sqlite"));
    let mut digests = Vec::new();
    for id in ["cold-a", "cold-b"] {
        let e = spud_proto::Value::Object(spud_proto::map_of([("event_id", id)]));
        let body = spud_proto::canonical::to_string(&e);
        let body_digest = spud_proto::digest::digest_value(&e).to_string();
        let mut m = spud_proto::Map::new();
        m.insert("id".into(), id.into());
        m.insert("body".into(), body.clone().into());
        m.insert("body_digest".into(), body_digest.clone().into());
        m.insert("state".into(), "done".into());
        m.insert("attempts".into(), 1.into());
        m.insert("result".into(), spud_proto::Value::Null);
        for k in ["created", "updated", "archived"] {
            m.insert(k.into(), spud_proto::Value::from_f64(1000.0).unwrap());
        }
        m.insert("notification".into(), spud_proto::Value::Null);
        m.insert("delivery_attempts".into(), spud_proto::Value::Null);
        let record = spud_proto::digest::digest_map(&m).to_string();
        cold.execute(
            "INSERT INTO events VALUES(?1,?2,?3,'done',1,NULL,1000.0,1000.0,1000.0,NULL,NULL,?4)",
            rusqlite::params![id, body, body_digest, record],
        )
        .unwrap();
        digests.push(body_digest);
    }
    drop(cold);
    // A received queue whose schema does not declare the marker id unique.
    let q = db(&root.path().join("queue.sqlite"));
    q.execute_batch("DROP TABLE archived_events;CREATE TABLE archived_events(id TEXT,body_digest TEXT,archived REAL);")
        .unwrap();
    q.execute("INSERT INTO archived_events VALUES('cold-a',?1,1000)", [&digests[0]]).unwrap();
    q.execute("INSERT INTO archived_events VALUES('cold-b',?1,1000)", [&digests[1]]).unwrap();
    drop(q);
    let b = Budget::default();
    verify::snapshot(root.path(), false, &b).unwrap();
    // Replace cold-b's marker by a second cold-a marker: two markers, two cold events.
    let q = db(&root.path().join("queue.sqlite"));
    q.execute("DELETE FROM archived_events WHERE id='cold-b'", []).unwrap();
    q.execute("INSERT INTO archived_events VALUES('cold-a',?1,1000)", [&digests[0]]).unwrap();
    drop(q);
    assert_eq!(verify::snapshot(root.path(), false, &b).unwrap_err().code(), "archived_evidence_integrity");
}

#[test]
fn semantic_verification_leaves_the_snapshot_untouched() {
    let source = dir();
    fixture(source.path());
    let bytes = exported(source.path());
    let b = Budget::default();
    let parent = dir();
    let snap = bundle::receive_bundle(bytes.as_slice(), parent.path(), "snap", &b).unwrap();
    let before = fingerprint(&snap);
    verify::snapshot(&snap, false, &b).unwrap();
    for name in ["queue.sqlite", "ledger.sqlite", "archive.sqlite"] {
        verify::database(&snap.join(name), &b).unwrap();
        spud_backup::snapshot::schema_surface(&snap.join(name), &b).unwrap();
    }
    assert_eq!(fingerprint(&snap), before);
    assert_eq!(entries(parent.path()), vec!["snap".to_owned()]);
}

#[test]
fn truncated_or_corrupt_sqlite_member_is_refused() {
    let source = dir();
    fixture(source.path());
    let good = members(&exported(source.path()));
    let b = Budget::default();
    let regular = |name: &str, data: &[u8]| (header(name, data.len() as u64, b'0', b""), data.to_vec());
    // Rebuild the manifest so the digests agree with the damaged bytes: only the
    // SQLite-level checks stand between the damage and publication.
    let rebuild = |damage: &dyn Fn(&mut Vec<u8>)| -> Vec<u8> {
        let mut files = good.clone();
        for (n, d) in files.iter_mut() {
            if n == "queue.sqlite" {
                damage(d);
            }
        }
        let mut facts = spud_proto::Map::new();
        for (n, d) in &files {
            if n != "manifest.json" {
                let f = spud_backup::FileFact {
                    size: d.len() as u64,
                    sha256: spud_proto::digest::sha256_hex(d).to_string(),
                };
                facts.insert(n.clone(), f.to_value());
            }
        }
        let mut m = spud_proto::Map::new();
        m.insert("schema_version".into(), 1.into());
        m.insert("created_at".into(), 1000.into());
        m.insert("files".into(), spud_proto::Value::Object(facts));
        let manifest = spud_proto::canonical::to_vec(&spud_proto::Value::Object(m));
        raw_bundle(
            files
                .iter()
                .map(|(n, d)| if n == "manifest.json" { regular(n, &manifest) } else { regular(n, d) })
                .collect(),
            &[],
        )
    };
    let parent = dir();
    // Honest rebuild passes (so the failures below are the damage, not the rebuild).
    bundle::receive_bundle(rebuild(&|_| {}).as_slice(), parent.path(), "ok", &b).unwrap();
    let parent = dir();
    let half = rebuild(&|d| d.truncate(d.len() / 2));
    assert!(bundle::receive_bundle(half.as_slice(), parent.path(), "half", &b).is_err());
    // A manifest can also describe a truncated final page or unaccounted
    // bytes after the final page. Neither belongs in a restored database.
    for delta in [-1_i64, 1, 65_536] {
        let bad = rebuild(&|data| data.resize((data.len() as i64 + delta) as usize, 0));
        assert_eq!(
            bundle::receive_bundle(bad.as_slice(), parent.path(), "bad-size", &b).unwrap_err().code(),
            "sqlite_integrity",
            "{delta}"
        );
    }
    let header_only = rebuild(&|d| d.truncate(50));
    assert_eq!(
        bundle::receive_bundle(header_only.as_slice(), parent.path(), "short", &b).unwrap_err().code(),
        "sqlite_integrity"
    );
    let wal = rebuild(&|d| {
        d[18] = 2;
        d[19] = 2;
    });
    assert_eq!(
        bundle::receive_bundle(wal.as_slice(), parent.path(), "wal", &b).unwrap_err().code(),
        "sqlite_integrity"
    );
    let garbage = rebuild(&|d| {
        let n = d.len();
        for x in d[n / 2..].iter_mut() {
            *x = 0xa5;
        }
    });
    assert!(bundle::receive_bundle(garbage.as_slice(), parent.path(), "garbage", &b).is_err());
    assert!(entries(parent.path()).is_empty(), "left {:?}", entries(parent.path()));
}

#[test]
fn wal_mode_sources_are_refused_not_copied_without_their_log() {
    let root = dir();
    fixture(root.path());
    // A writer that keeps committed rows only in the WAL (never checkpointed while open).
    let writer = spud_store::open_rw(
        &DbPath::new(root.path().join("queue.sqlite")).unwrap(),
        &OpenOptions { journal_mode: spud_store::JournalMode::Wal, ..OpenOptions::python_shared() },
    )
    .unwrap();
    writer.execute_batch("PRAGMA wal_autocheckpoint=0").unwrap();
    writer.execute("INSERT INTO archived_events VALUES('wal-only','x',1)", []).unwrap();
    let temp = dir();
    let b = Budget::default();
    let err = export::export_snapshot(Vec::new(), root.path(), temp.path(), None, &b).unwrap_err();
    assert_eq!(err.code(), "backup_requires_delete_journal");
    assert!(entries(temp.path()).is_empty());
    let stage = dir();
    let err = spud_backup::snapshot::capture(root.path(), stage.path(), None, 2, &b).unwrap_err();
    assert_eq!(err.code(), "snapshot_requires_delete_journal");
    drop(writer);
}

// ---------------------------------------------------------------------------
// Wave 15G regression tests (2026-12-10).
// ---------------------------------------------------------------------------

/// The v1 members in `root` as they are, with the manifest an honest job would have written.
fn pinned(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut facts = spud_proto::Map::new();
    let mut out = Vec::new();
    for name in ["archive.sqlite", "ledger.sqlite", "queue.sqlite"] {
        let data = std::fs::read(root.join(name)).unwrap();
        let sha256 = spud_proto::digest::sha256_hex(&data).to_string();
        facts.insert(name.into(), spud_backup::FileFact { size: data.len() as u64, sha256 }.to_value());
        out.push((name.to_owned(), data));
    }
    let mut m = spud_proto::Map::new();
    m.insert("schema_version".into(), 1.into());
    m.insert("created_at".into(), 1000.into());
    m.insert("files".into(), spud_proto::Value::Object(facts));
    out.push(("manifest.json".into(), spud_proto::canonical::to_vec(&spud_proto::Value::Object(m))));
    out
}
fn packed(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    raw_bundle(members.iter().map(|(n, d)| (header(n, d.len() as u64, b'0', b""), d.clone())).collect(), &[])
}

#[test]
fn v1_refuses_triggers_views_and_generated_columns_everywhere() {
    let b = Budget::default();
    let attempt = |member: &str, sql: &str| -> Vec<(&'static str, Result<(), String>)> {
        let root = dir();
        fixture(root.path());
        let changed = db(&root.path().join(member));
        changed.execute_batch(sql).unwrap();
        drop(changed);
        let members = pinned(root.path());
        let code = |e: spud_backup::BackupError| e.code().to_owned();
        let (parent, temp) = (dir(), dir());
        let received =
            bundle::receive_bundle(packed(&members).as_slice(), parent.path(), "dest", &b).map(drop).map_err(code);
        assert_eq!(received.is_ok(), parent.path().join("dest").exists());
        let snap = dir();
        for (name, data) in &members {
            spud_store::fs::write_private_file_atomic(&snap.path().join(name), data).unwrap();
        }
        let restored = archive::restore_snapshot(snap.path(), parent.path(), "restored", &b).map(drop).map_err(code);
        assert_eq!(restored.is_ok(), parent.path().join("restored").exists());
        let exported = export::export_snapshot(Vec::new(), root.path(), temp.path(), None, &b).map_err(code);
        assert!(entries(temp.path()).is_empty());
        vec![("receive", received), ("restore", restored), ("export", exported)]
    };
    // The rebuilt archive itself is fine.
    for (step, result) in attempt("queue.sqlite", "CREATE INDEX harmless ON events(state)") {
        assert_eq!(result, Ok(()), "{step}");
    }
    for (member, sql) in [
        ("queue.sqlite", "CREATE TRIGGER t AFTER INSERT ON events BEGIN DELETE FROM events; END"),
        ("archive.sqlite", "CREATE TRIGGER t BEFORE DELETE ON events BEGIN SELECT RAISE(IGNORE); END"),
        ("ledger.sqlite", "CREATE VIEW v AS SELECT * FROM entries"),
        ("queue.sqlite", "ALTER TABLE archived_events RENAME TO old; CREATE VIEW archived_events AS SELECT * FROM old"),
        ("queue.sqlite", "ALTER TABLE events ADD COLUMN shadow TEXT GENERATED ALWAYS AS ('x') VIRTUAL"),
        ("ledger.sqlite", "ALTER TABLE entries ADD COLUMN shadow TEXT GENERATED ALWAYS AS ('x') VIRTUAL"),
    ] {
        for (step, result) in attempt(member, sql) {
            assert_eq!(result, Err("snapshot_schema_surface".to_owned()), "{step}: {sql}");
        }
    }
}

#[test]
fn a_generated_column_cannot_slide_a_column_out_from_under_the_record_digest() {
    let root = dir();
    let e = spud_proto::Value::Object(spud_proto::map_of([("event_id", "cold-a")]));
    let body = spud_proto::canonical::to_string(&e);
    let body_digest = spud_proto::digest::digest_value(&e).to_string();
    let mut m = spud_proto::Map::new();
    m.insert("id".into(), "cold-a".into());
    m.insert("body".into(), body.clone().into());
    m.insert("body_digest".into(), body_digest.clone().into());
    m.insert("state".into(), "decoy".into());
    let record = spud_proto::digest::digest_map(&m).to_string();
    let path = root.path().join("archive.sqlite");
    let cold = db(&path);
    // `SELECT *` yields `shift`, `table_info` does not name it: every later value is read under the
    // name before its own, and `state` under none.
    cold.execute_batch(&format!(
        "CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,
         shift TEXT GENERATED ALWAYS AS ('{record}') VIRTUAL,record_digest TEXT,state TEXT)"
    ))
    .unwrap();
    cold.execute(
        "INSERT INTO events(id,body,body_digest,record_digest,state) VALUES('cold-a',?1,?2,'decoy','rewritten')",
        [&body, &body_digest],
    )
    .unwrap();
    drop(cold);
    let found = verify::cases(&path, true, &Budget::default());
    assert_eq!(found.unwrap_err().code(), "snapshot_schema_surface");
}

#[test]
fn a_computed_value_larger_than_any_record_is_not_materialized() {
    let root = dir();
    let path = root.path().join("ledger.sqlite");
    let l = db(&path);
    l.execute_batch(
        "CREATE TABLE entries(seq INTEGER PRIMARY KEY,body TEXT,previous TEXT,hash TEXT,
         kind TEXT GENERATED ALWAYS AS (hex(zeroblob(16000000))) VIRTUAL);
         INSERT INTO entries(seq,body,previous,hash) VALUES(1,'null','x','y');",
    )
    .unwrap();
    drop(l);
    assert!(std::fs::metadata(&path).unwrap().len() < 64 * 1024);
    match verify::ledger(&path, &Budget::default()).unwrap_err() {
        spud_backup::BackupError::Sqlite(e) => {
            assert_eq!(e.sqlite_error_code(), Some(rusqlite::ErrorCode::TooBig))
        }
        e => panic!("32 MB were read out of a small file first: {}", e.code()),
    }
}

#[test]
fn the_spelling_of_a_ledger_table_cannot_hide_it_from_verification() {
    let b = Budget::default();
    let root = dir();
    fixture(root.path());
    let path = root.path().join("ledger.sqlite");
    verify::ledger(&path, &b).unwrap();
    // SQLite finds these tables under their usual names; so does whatever opens the restored file.
    let l = db(&path);
    l.execute_batch("DROP TABLE ledger_head;CREATE TABLE Ledger_Head(id INTEGER PRIMARY KEY,seq INTEGER,hash TEXT);INSERT INTO ledger_head VALUES(1,9,'wrong');").unwrap();
    drop(l);
    assert_eq!(verify::ledger(&path, &b).unwrap_err().code(), "ledger_head_integrity");
    let l = db(&path);
    l.execute_batch("DROP TABLE ledger_head;DROP TABLE ledger_parts;CREATE TABLE Ledger_Parts(phase TEXT);INSERT INTO ledger_parts VALUES('prepared');").unwrap();
    drop(l);
    assert_eq!(verify::ledger(&path, &b).unwrap_err().code(), "ledger_prefix_verifier_required");
}

/// A wall clock that cannot be written into a manifest.
struct BadWall(f64);
impl spud_backup::Clock for BadWall {
    fn monotonic(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
    fn wall(&self) -> f64 {
        self.0
    }
}

#[test]
fn an_export_no_receiver_would_accept_is_refused() {
    let root = dir();
    fixture(root.path());
    for wall in [f64::NAN, f64::INFINITY, -1.0] {
        let temp = dir();
        let b = Budget::unbounded(std::sync::Arc::new(BadWall(wall)));
        let err = export::export_snapshot(Vec::new(), root.path(), temp.path(), None, &b).unwrap_err();
        assert_eq!(err.code(), "invalid_manifest_time", "{wall}");
        assert!(entries(temp.path()).is_empty());
    }
}

/// At each deadline check, notes every name in `cache` that is no object: what a kill there leaves.
struct CacheWatch {
    cache: std::path::PathBuf,
    seen: std::sync::Mutex<Vec<String>>,
}
impl spud_backup::Clock for CacheWatch {
    fn monotonic(&self) -> std::time::Duration {
        if self.cache.exists() {
            let strange = entries(&self.cache).into_iter().filter(|n| n.len() != 71 || !n.ends_with(".sqlite"));
            self.seen.lock().unwrap().extend(strange);
        }
        std::time::Duration::ZERO
    }
    fn wall(&self) -> f64 {
        1000.0
    }
}
/// Accepts everything: these tests are about the cache's housekeeping.
struct Lax;
impl spud_backup::incremental::ObjectVerifier for Lax {
    fn verify(&self, _: &Path, _: bool, _: &Budget) -> Result<(), spud_backup::BackupError> {
        Ok(())
    }
}
impl spud_backup::snapshot::SnapshotVerifier for Lax {
    fn verify_envelope(
        &self,
        _: &Path,
        _: &spud_backup::snapshot::Manifest,
        _: &Budget,
    ) -> Result<(), spud_backup::BackupError> {
        Ok(())
    }
    fn verify(
        &self,
        _: &Path,
        _: &spud_backup::snapshot::Manifest,
        _: &Budget,
    ) -> Result<(), spud_backup::BackupError> {
        Ok(())
    }
    fn verify_object(
        &self,
        _: &Path,
        _: &str,
        _: Option<&spud_backup::snapshot::CasePart>,
        _: Option<&spud_backup::snapshot::LedgerPart>,
        _: &Budget,
    ) -> Result<(), spud_backup::BackupError> {
        Ok(())
    }
}
/// A reader that a signal interrupts before every read.
struct Eintr<R> {
    inner: R,
    due: bool,
}
impl<R: std::io::Read> std::io::Read for Eintr<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.due = !self.due;
        if self.due {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(1000);
        self.inner.read(&mut buf[..n])
    }
}
struct OneObject(Vec<u8>);
impl spud_backup::snapshot::FetchObjects for OneObject {
    fn fetch(&mut self, _: bool, _: &str, _: &Budget) -> Result<Box<dyn std::io::Read>, spud_backup::BackupError> {
        Ok(Box::new(Eintr { inner: std::io::Cursor::new(self.0.clone()), due: false }))
    }
}
/// A v2 envelope of the fixture, with one sealed case part.
fn envelope(part: &[u8]) -> Vec<u8> {
    let root = dir();
    fixture(root.path());
    db(&root.path().join("archive-catalog.sqlite")).execute_batch("CREATE TABLE segments(sha256 TEXT)").unwrap();
    let mut files = std::collections::BTreeMap::new();
    let mut members = Vec::new();
    for name in ["queue.sqlite", "archive.sqlite", "ledger.sqlite", "archive-catalog.sqlite"] {
        let data = std::fs::read(root.path().join(name)).unwrap();
        let sha256 = spud_proto::digest::sha256_hex(&data).to_string();
        files.insert(name.to_owned(), spud_backup::FileFact { size: data.len() as u64, sha256 });
        members.push((name.to_owned(), data));
    }
    let content_digest = "a".repeat(64);
    let part_fact = spud_backup::snapshot::CasePart { size: part.len() as u64, records: 1, content_digest };
    let manifest = spud_backup::snapshot::Manifest {
        schema_version: 2,
        created_at: 1000.into(),
        files,
        parts: [(spud_proto::digest::sha256_hex(part).to_string(), part_fact)].into(),
        ledger_parts: None,
    };
    members.push(("manifest.json".into(), manifest.encode().unwrap()));
    packed(&members)
}

#[test]
fn a_kill_while_an_object_is_cached_leaves_a_usable_cache() {
    let part = vec![7u8; 200_000];
    let watched = |cache: std::path::PathBuf| {
        let watch = std::sync::Arc::new(CacheWatch { cache, seen: Default::default() });
        (Budget::until(watch.clone(), std::time::Duration::from_secs(1)), watch)
    };
    let parent = dir();
    let (b, watch) = watched(parent.path().join(".case-objects"));
    let raw = envelope(&part);
    let mut fetch = OneObject(part.clone());
    let snap = spud_backup::snapshot::receive(raw.as_slice(), parent.path(), "snap", 2, &mut fetch, &Lax, &b).unwrap();
    // Anything but an object in there refuses every later receive, until somebody cleans it up.
    assert_eq!(*watch.seen.lock().unwrap(), Vec::<String>::new());
    let sha256 = spud_proto::digest::sha256_hex(&part).to_string();
    let object = format!("{sha256}.sqlite");
    assert_eq!(entries(&parent.path().join(".case-objects")), vec![object.clone()]);
    assert_eq!(std::fs::read(snap.join("archive-segments").join(&object)).unwrap(), part);
    let members = ["archive-segments", "archive.sqlite", "ledger.sqlite", "manifest.json", "queue.sqlite"];
    assert_eq!(entries(&snap), members);

    let parent = dir();
    let cache = parent.path().join(".case-objects");
    spud_backup::files::make_private_dir(&cache).unwrap();
    let (b, watch) = watched(cache.clone());
    let fact = spud_backup::FileFact { size: part.len() as u64, sha256 };
    spud_backup::incremental::cache_object(&mut part.as_slice(), &cache, &fact, false, &Lax, &b).unwrap();
    assert_eq!(*watch.seen.lock().unwrap(), Vec::<String>::new());
    assert_eq!(entries(&cache), vec![object]);
    assert_eq!(entries(parent.path()), vec![".case-objects", ".snapshot-cache.lock"]);
}

#[test]
fn caching_an_object_never_breaks_the_limits_a_receive_checks() {
    let b = Budget::default();
    let fact = |data: &[u8]| spud_backup::FileFact {
        size: data.len() as u64,
        sha256: spud_proto::digest::sha256_hex(data).to_string(),
    };
    let parent = dir();
    let (cases, ledgers) = (parent.path().join(".case-objects"), parent.path().join(".ledger-objects"));
    for cache in [&cases, &ledgers] {
        spud_backup::files::make_private_dir(cache).unwrap();
    }
    let put = |data: &[u8], cache: &Path, ledger: bool| {
        spud_backup::incremental::cache_object(&mut &*data, cache, &fact(data), ledger, &Lax, &b).map(drop)
    };
    // No manifest can name a ledger object this large, and a receive refuses a cache that holds one.
    let large = vec![0u8; 16 * 1024 * 1024 + 1];
    assert_eq!(put(&large, &ledgers, true).unwrap_err().code(), "snapshot_object");
    assert_eq!(put(&large, &ledgers, false).unwrap_err().code(), "snapshot_object");
    assert!(entries(&ledgers).is_empty());
    // Both kinds together: 128.
    for i in 0..128 {
        let cache = if i < 100 { &cases } else { &ledgers };
        spud_store::fs::write_private_file_atomic(&cache.join(format!("{i:064x}.sqlite")), b"x").unwrap();
    }
    assert_eq!(put(b"one more", &cases, false).unwrap_err().code(), "snapshot_cache_limit");
    assert_eq!(entries(&cases).len() + entries(&ledgers).len(), 128);
}

#[test]
fn a_signal_during_a_read_is_not_a_bad_archive() {
    let b = Budget::default();
    let source = dir();
    fixture(source.path());
    let parent = dir();
    // Padded, so the gzip trailer's own reads are interrupted too.
    let mut bytes = exported(source.path());
    bytes.extend_from_slice(&[0u8; 200_000]);
    let reader = Eintr { inner: bytes.as_slice(), due: false };
    bundle::receive_bundle(reader, parent.path(), "v1", &b).unwrap();

    let part = vec![7u8; 5000];
    let mut fetch = OneObject(part.clone());
    let raw = envelope(&part);
    spud_backup::snapshot::receive(raw.as_slice(), parent.path(), "v2", 2, &mut fetch, &Lax, &b).unwrap();

    let cache = dir();
    let sha256 = spud_proto::digest::sha256_hex(&part).to_string();
    let fact = spud_backup::FileFact { size: part.len() as u64, sha256 };
    let mut reader = Eintr { inner: part.as_slice(), due: false };
    spud_backup::incremental::cache_object(&mut reader, cache.path(), &fact, false, &Lax, &b).unwrap();
}

#[test]
fn restores_refuse_aliased_directories_and_shared_inodes() {
    use std::os::unix::fs::symlink;
    let (source, vault, parent) = (dir(), dir(), dir());
    fixture(source.path());
    let b = Budget::default();
    let raw = exported(source.path());
    let snap = bundle::receive_bundle(raw.as_slice(), vault.path(), "snap", &b).unwrap();
    let link = source.path().join("link");
    symlink(vault.path(), &link).unwrap();
    let target = source.path().join("target");
    symlink(parent.path(), &target).unwrap();
    assert_eq!(
        archive::restore_snapshot(&link.join("snap"), parent.path(), "out", &b).unwrap_err().code(),
        "snapshot_permissions"
    );
    assert_eq!(
        archive::restore_snapshot(&snap, &target.join(""), "out", &b).unwrap_err().code(),
        "backup_parent_permissions"
    );
    for name in bundle::REQUIRED {
        let other = source.path().join("other-name");
        std::fs::hard_link(snap.join(name), &other).unwrap();
        assert_eq!(
            archive::restore_snapshot(&snap, parent.path(), "out", &b).unwrap_err().code(),
            "segment_permissions",
            "{name}"
        );
        std::fs::remove_file(other).unwrap();
    }
    assert!(entries(parent.path()).is_empty());
    archive::restore_snapshot(&snap, parent.path(), "out", &b).unwrap();
}

#[test]
fn direct_capture_and_unpack_require_an_empty_private_stage() {
    let (source, stage) = (dir(), dir());
    let b = Budget::default();
    fixture(source.path());
    let bytes = exported(source.path());
    let manifest = stage.path().join("manifest.json");
    spud_store::fs::write_private_file_atomic(&manifest, b"previous").unwrap();
    for result in [
        export::capture(source.path(), stage.path(), None, &b).map(drop),
        spud_backup::snapshot::capture(source.path(), stage.path(), None, 2, &b).map(drop),
        bundle::unpack(bytes.as_slice(), stage.path(), &b).map(drop),
    ] {
        assert_eq!(result.unwrap_err().code(), "snapshot_stage_not_empty");
        assert_eq!(entries(stage.path()), ["manifest.json"]);
        assert_eq!(std::fs::read(&manifest).unwrap(), b"previous");
    }
    std::fs::remove_file(manifest).unwrap();
    std::fs::set_permissions(stage.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(bundle::unpack(bytes.as_slice(), stage.path(), &b).unwrap_err().code(), "snapshot_permissions");
    assert!(entries(stage.path()).is_empty());
}

#[test]
fn v1_export_checks_the_stream_against_the_captured_manifest() {
    // A change in the private staging copy after capture must not produce a
    // successful export, even if the new database is valid and has the same size.
    struct Changed<'a> {
        parent: &'a Path,
        changed: bool,
    }
    impl std::io::Write for Changed<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if !self.changed {
                let stage = std::fs::read_dir(self.parent)?.next().unwrap()?.path();
                let path = stage.join("queue.sqlite");
                let before = std::fs::metadata(&path)?.len();
                let copy = db(&path);
                copy.execute("UPDATE events SET attempts=4", []).unwrap();
                copy.close().unwrap();
                assert_eq!(std::fs::metadata(&path)?.len(), before);
                self.changed = true;
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (source, temp) = (dir(), dir());
    fixture(source.path());
    let mut sink = Changed { parent: temp.path(), changed: false };
    let result = export::export_snapshot(&mut sink, source.path(), temp.path(), None, &Budget::default());
    assert!(sink.changed);
    assert_eq!(result.unwrap_err().code(), "snapshot_file_integrity");
    assert!(entries(temp.path()).is_empty());
}

#[test]
fn empty_case_stores_still_need_evidence_columns() {
    for (name, column) in [("queue.sqlite", "body"), ("archive.sqlite", "record_digest")] {
        let source = dir();
        fixture(source.path());
        let path = source.path().join(name);
        db(&path).execute_batch(&format!("DELETE FROM events; ALTER TABLE events DROP COLUMN {column}")).unwrap();
        let raw = packed(&pinned(source.path()));
        let parent = dir();
        assert_eq!(
            bundle::receive_bundle(raw.as_slice(), parent.path(), "out", &Budget::default()).unwrap_err().code(),
            "snapshot_schema_surface"
        );
        assert!(entries(parent.path()).is_empty());
    }
}

#[test]
fn a_ledger_head_must_be_unique_even_without_a_schema_constraint() {
    let source = dir();
    fixture(source.path());
    let path = source.path().join("ledger.sqlite");
    let b = Budget::default();
    db(&path)
        .execute_batch(
            "ALTER TABLE ledger_head RENAME TO original;
             CREATE TABLE ledger_head AS SELECT * FROM original;",
        )
        .unwrap();
    verify::ledger(&path, &b).unwrap();
    for id in [1, 2] {
        db(&path).execute("INSERT INTO ledger_head SELECT ?1,seq,hash FROM original", [id]).unwrap();
        assert_eq!(verify::ledger(&path, &b).unwrap_err().code(), "ledger_head_integrity");
        db(&path).execute("DELETE FROM ledger_head WHERE rowid=2", []).unwrap();
    }
}

#[test]
fn catalog_capture_retains_mixed_case_ledger_and_rejects_repeated_digests() {
    use spud_backup::{files, snapshot};
    let b = Budget::default();
    let source = dir();
    fixture(source.path());
    let root = source.path();
    let capture = || snapshot::capture(root, dir().path(), None, 3, &b);
    // These are catalog fixtures only. Object semantics are checked later by
    // the mandatory verifier at export and receive.
    let object = |folder: &str| {
        let directory = root.join(folder);
        files::make_private_dir(&directory).unwrap();
        let path = directory.join("part.sqlite");
        db(&path).execute_batch("CREATE TABLE sample(value INTEGER)").unwrap();
        let fact = files::copy_checked(&path, None, 1024 * 1024, &b, files::SEGMENT_DIGEST).unwrap();
        std::fs::rename(&path, directory.join(format!("{}.sqlite", fact.sha256))).unwrap();
        fact
    };
    let ledger = object("ledger-segments");
    let path = root.join("ledger.sqlite");
    {
        let l = db(&path);
        l.execute_batch(
            "DROP TABLE ledger_parts;
             CREATE TABLE Ledger_Parts(sha256 TEXT,bytes INTEGER,records INTEGER,
                first_seq INTEGER,last_seq INTEGER,previous TEXT,final_hash TEXT);",
        )
        .unwrap();
        l.execute(
            "INSERT INTO Ledger_Parts VALUES(?1,?2,1,1,1,?3,?4)",
            rusqlite::params![ledger.sha256, i64::try_from(ledger.size).unwrap(), "0".repeat(64), "a".repeat(64)],
        )
        .unwrap();
    }
    assert!(capture().unwrap().ledger_parts.unwrap().contains_key(&ledger.sha256));
    db(&path).execute_batch("INSERT INTO Ledger_Parts SELECT * FROM Ledger_Parts;").unwrap();
    assert_eq!(capture().unwrap_err().code(), "snapshot_catalog_integrity");
    db(&path).execute_batch("DELETE FROM Ledger_Parts WHERE rowid=2;").unwrap();

    let case = object("archive-segments");
    let path = root.join("archive-segments/catalog.sqlite");
    {
        let c = db(&path);
        c.execute_batch("CREATE TABLE segments(sha256 TEXT,bytes INTEGER,records INTEGER,content_digest TEXT);")
            .unwrap();
        c.execute(
            "INSERT INTO segments VALUES(?1,?2,1,?3)",
            rusqlite::params![case.sha256, i64::try_from(case.size).unwrap(), "b".repeat(64)],
        )
        .unwrap();
    }
    assert!(capture().unwrap().parts.contains_key(&case.sha256));
    db(&path).execute_batch("INSERT INTO segments SELECT * FROM segments;").unwrap();
    assert_eq!(capture().unwrap_err().code(), "snapshot_catalog_integrity");
}

#[test]
fn object_caching_refuses_an_aliased_root_before_writing() {
    let (parent, cache) = (dir(), dir());
    let link = parent.path().join("alias");
    std::os::unix::fs::symlink(cache.path(), &link).unwrap();
    let data = b"sample";
    let fact =
        spud_backup::FileFact { size: data.len() as u64, sha256: spud_proto::digest::sha256_hex(data).to_string() };
    let result = spud_backup::incremental::cache_object(
        &mut data.as_slice(),
        &link.join(""),
        &fact,
        false,
        &Lax,
        &Budget::default(),
    );
    assert_eq!(result.unwrap_err().code(), "segment_permissions");
    assert!(entries(cache.path()).is_empty());
}
