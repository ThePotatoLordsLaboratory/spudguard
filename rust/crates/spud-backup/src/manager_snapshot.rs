//! Distinct segment-free offline-manager snapshot. Library only, no transport.
//! All entrypoints require an explicit semantic verifier. Matching build only.
use crate::{
    BackupError, Budget, FileFact,
    error::{Result, ensure},
    files, sqlite,
};
use serde::{Deserialize, Serialize};
use spud_store::Db;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};
pub const FORMAT: &str = "spudguard.offline-manager-snapshot.v1";
pub const ROLE: &str = "segment-free-offline-manager";
pub const MARKER: &[u8] = b"spudguard.offline-manager.v1\nno-live-transports\n";
const DB: &str = "offline-queue.sqlite";
const MANIFEST: &str = "manifest.json";
const MAGIC: &[u8] = b"SPUDGUARD-OFFLINE-MANAGER-SNAPSHOT-1\n";
const MAX_DB: u64 = 32 * 1024 * 1024;
const MAX_MANIFEST: usize = 4096;
const DEADLINE: &str = "manager_snapshot_deadline";
const INVALID: &str = "manager_snapshot_manifest";
/// Build, exact producer schema, and immutable checkpoint binding. Inert facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagerFacts {
    pub build: String,
    pub schema_sha256: String,
    pub checkpoint_sha256: String,
}
/// Required for capture, export, receive and restore; no default implementation.
/// Implementations must be read-only, bounded, propagate the supplied absolute
/// deadline, and refuse all unsupported semantics before returning facts.
pub trait ManagerVerifier {
    fn verify(&self, db: &mut Db, budget: &Budget) -> Result<ManagerFacts>;
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub role: String,
    pub version: u32,
    pub facts: ManagerFacts,
    pub files: BTreeMap<String, FileFact>,
}
fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn validate_manifest(m: &Manifest) -> Result<()> {
    ensure(m.format == FORMAT && m.role == ROLE && m.version == 1, INVALID)?;
    ensure(digest(&m.facts.build) && digest(&m.facts.schema_sha256) && digest(&m.facts.checkpoint_sha256), INVALID)?;
    ensure(m.files.keys().map(String::as_str).eq(["OFFLINE-ONLY", DB]), INVALID)?;
    for (name, f) in &m.files {
        ensure(digest(&f.sha256) && f.size > 0 && f.size <= if name == DB { MAX_DB } else { 128 }, INVALID)?;
    }
    let marker = m.files.get("OFFLINE-ONLY").ok_or(BackupError::rejected(INVALID))?;
    ensure(
        marker.size == MARKER.len() as u64 && marker.sha256 == spud_proto::digest::sha256_hex(MARKER).as_str(),
        INVALID,
    )
}
fn encode(m: &Manifest) -> Result<Vec<u8>> {
    validate_manifest(m)?;
    let b = spud_proto::canonical::to_vec_serialize(m).map_err(|_| BackupError::rejected(INVALID))?;
    ensure(b.len() <= MAX_MANIFEST, INVALID)?;
    Ok(b)
}
fn decode(bytes: &[u8]) -> Result<Manifest> {
    ensure(bytes.len() <= MAX_MANIFEST, INVALID)?;
    let m: Manifest = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::MANIFEST)
        .map_err(|e| BackupError::rejected(e.code()))?;
    ensure(encode(&m)? == bytes, INVALID)?;
    Ok(m)
}
fn inventory(path: &Path, snapshot: bool) -> Result<()> {
    spud_store::DbPath::new(path.join(DB))?;
    spud_store::fs::check_private_dir(path)?;
    ensure(std::fs::canonicalize(path)? == path, "manager_snapshot_path_alias")?;
    ensure(
        files::private(path, true, "manager_snapshot_permissions")?.mode() & 0o777 == 0o700,
        "manager_snapshot_permissions",
    )?;
    let names = files::list_names(path, 4, "manager_snapshot_inventory")?;
    let expected = if snapshot { vec!["OFFLINE-ONLY", DB, MANIFEST] } else { vec!["OFFLINE-ONLY", DB] };
    ensure(
        names.len() == expected.len() && expected.iter().all(|n| names.contains(std::ffi::OsStr::new(n))),
        "manager_snapshot_inventory",
    )?;
    for name in expected {
        let p = path.join(name);
        let meta = files::private(&p, false, "manager_snapshot_permissions")?;
        ensure(meta.nlink() == 1 && meta.mode() & 0o777 == 0o600, "manager_snapshot_permissions")?;
        ensure(
            meta.len()
                <= if name == DB {
                    MAX_DB
                } else if name == MANIFEST {
                    MAX_MANIFEST as u64
                } else {
                    128
                },
            "manager_snapshot_limit",
        )?;
    }
    let bytes = spud_store::fs::read_private_file_bounded(
        &path.join("OFFLINE-ONLY"),
        128,
        spud_store::fs::ModeRule::ExactlyOwnerRw,
    )?;
    ensure(bytes == MARKER, "manager_snapshot_marker")
}
fn facts(path: &Path, b: &Budget) -> Result<BTreeMap<String, FileFact>> {
    let mut out = BTreeMap::new();
    for name in ["OFFLINE-ONLY", DB] {
        out.insert(
            name.to_owned(),
            files::copy_checked(
                &path.join(name),
                None,
                if name == DB { MAX_DB } else { 128 },
                b,
                files::SNAPSHOT_COPY,
            )?,
        );
    }
    Ok(out)
}
fn semantic(path: &Path, v: &dyn ManagerVerifier, b: &Budget) -> Result<ManagerFacts> {
    let mut db = sqlite::open_untrusted(&path.join(DB), b, DEADLINE)?;
    ensure(sqlite::integrity_ok(&db, "main")?, "manager_snapshot_integrity")?;
    let result = v.verify(&mut db, b)?;
    db.close()?;
    b.check(DEADLINE)?;
    Ok(result)
}
fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = files::create_new_private(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn manifest(path: &Path) -> Result<Manifest> {
    let bytes = spud_store::fs::read_private_file_bounded(
        &path.join(MANIFEST),
        MAX_MANIFEST as u64,
        spud_store::fs::ModeRule::ExactlyOwnerRw,
    )?;
    decode(&bytes)
}
/// Exact inventory, file pins and full mandatory semantic validation. Does not
/// reopen the Manager, reset state, create receipts, or migrate old builds.
pub fn verify(path: &Path, v: &dyn ManagerVerifier, budget: &Budget) -> Result<Manifest> {
    let b = budget.tightened(Duration::from_secs(30));
    b.check(DEADLINE)?;
    inventory(path, true)?;
    let m = manifest(path)?;
    ensure(facts(path, &b)? == m.files, "manager_snapshot_file_fact")?;
    ensure(semantic(path, v, &b)? == m.facts, "manager_snapshot_semantic_fact")?;
    inventory(path, true)?;
    ensure(facts(path, &b)? == m.files, "manager_snapshot_changed")?;
    b.check(DEADLINE)?;
    Ok(m)
}
fn parent<'a>(dest: &'a Path, b: &Budget) -> Result<&'a Path> {
    b.check(DEADLINE)?;
    ensure(dest.is_absolute(), "manager_snapshot_absolute_path")?;
    ensure(!files::lexists(dest)?, "manager_snapshot_destination_exists")?;
    let p = dest.parent().ok_or(BackupError::rejected("manager_snapshot_destination"))?;
    spud_store::DbPath::new(dest.join(DB))?;
    spud_store::fs::check_private_dir(p)?;
    ensure(std::fs::canonicalize(p)? == p, "manager_snapshot_path_alias")?;
    Ok(p)
}
fn publish(stage: &Path, dest: &Path, b: &Budget) -> Result<()> {
    b.check(DEADLINE)?;
    files::fsync_directory(stage)?;
    b.check(DEADLINE)?;
    // Last fallible operation is atomic no-replace publication. Parent fsync
    // follows, but a post-rename fsync failure is intentionally not reported as
    // a failed unpublished operation (durability is not crash qualification).
    files::rename_noreplace(stage, dest)?;
    let _ = files::fsync_directory(dest.parent().ok_or(BackupError::rejected("manager_snapshot_destination"))?);
    Ok(())
}
/// Capture an existing offline source with the online backup API. Only the two
/// runtime role files are admitted; segments (even an empty directory) refuse.
/// No raw database reader is used while a SQLite connection remains open.
pub fn capture(source: &Path, dest: &Path, v: &dyn ManagerVerifier, budget: &Budget) -> Result<Manifest> {
    let b = budget.tightened(Duration::from_secs(30));
    let p = parent(dest, &b)?;
    inventory(source, false)?;
    // Both paths are canonical here: the stage and result stay outside the source.
    ensure(!p.starts_with(source), "manager_snapshot_destination_inside_source")?;
    // Current offline Manager producer is DELETE-journal. Check through the
    // existing leased store helper before SQLite can touch an unsupported WAL
    // source. Caller must close its offline producer handle before capture.
    files::require_rollback_header(&source.join(DB), "manager_snapshot_rollback_required")?;
    let source_sig = files::signature(&files::lstat(&source.join(DB))?);
    let stage = files::TempDir::new(Some(p), ".manager-capture-")?;
    {
        let mut db = sqlite::open_read(&source.join(DB), &b, DEADLINE)?;
        v.verify(&mut db, &b)?;
        sqlite::backup_alias(&db, "main", &stage.path().join(DB), MAX_DB, "manager_snapshot_limit", &b, DEADLINE)?;
        db.close()?;
    }
    ensure(source_sig == files::signature(&files::lstat(&source.join(DB))?), "manager_snapshot_source_changed")?;
    inventory(source, false)?;
    write_file(&stage.path().join("OFFLINE-ONLY"), MARKER)?;
    let m = Manifest {
        format: FORMAT.into(),
        role: ROLE.into(),
        version: 1,
        facts: semantic(stage.path(), v, &b)?,
        files: facts(stage.path(), &b)?,
    };
    write_file(&stage.path().join(MANIFEST), &encode(&m)?)?;
    verify(stage.path(), v, &b)?;
    publish(stage.path(), dest, &b)?;
    Ok(m)
}
/// Bounded canonical framing, deliberately separate from v1-v3 archive formats:
/// fixed magic, big-endian u32 manifest length, canonical manifest, then exact
/// marker and queue bytes. No names, links, compression or extra members on wire.
/// The caller owns any partial output after a Write error; no snapshot publishes.
pub fn export(path: &Path, out: &mut dyn Write, v: &dyn ManagerVerifier, budget: &Budget) -> Result<Manifest> {
    let b = budget.tightened(Duration::from_secs(30));
    let m = verify(path, v, &b)?;
    let bytes = encode(&m)?;
    let mut w = crate::wire::BoundedWriter::new(out, MAX_DB + 128 + MAX_MANIFEST as u64 + 128, b.clone());
    w.write_all(MAGIC)?;
    w.write_all(&(bytes.len() as u32).to_be_bytes())?;
    w.write_all(&bytes)?;
    for name in ["OFFLINE-ONLY", DB] {
        let f = files::copy_checked(
            &path.join(name),
            Some(&mut w),
            if name == DB { MAX_DB } else { 128 },
            &b,
            files::SNAPSHOT_COPY,
        )?;
        ensure(m.files.get(name) == Some(&f), "manager_snapshot_changed")?;
    }
    b.check(DEADLINE)?;
    w.flush()?;
    b.check(DEADLINE)?;
    Ok(m)
}
/// A short peer stream is a rejected input, not a local I/O failure.
fn read_exact_or_truncated<R: Read + ?Sized>(input: &mut R, buf: &mut [u8]) -> Result<()> {
    match input.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(BackupError::rejected("manager_snapshot_truncated"))
        }
        Err(e) => Err(e.into()),
    }
}
/// Receive into a new private stage, checking pins and mandatory semantics before
/// publication. Read/Write implementations must themselves bound blocking I/O;
/// the library checks the shared budget between each <=64KiB operation.
pub fn receive(input: &mut dyn Read, dest: &Path, v: &dyn ManagerVerifier, budget: &Budget) -> Result<Manifest> {
    let b = budget.tightened(Duration::from_secs(30));
    let p = parent(dest, &b)?;
    let mut input = crate::wire::BoundedReader::new(
        input,
        MAX_DB + 128 + MAX_MANIFEST as u64 + 128,
        "manager_snapshot_stream_limit",
    )
    .with_budget(b.clone(), DEADLINE);
    let mut magic = vec![0; MAGIC.len()];
    read_exact_or_truncated(&mut input, &mut magic)?;
    ensure(magic == MAGIC, "manager_snapshot_wire")?;
    let mut len = [0; 4];
    read_exact_or_truncated(&mut input, &mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    ensure(n <= MAX_MANIFEST, INVALID)?;
    let mut bytes = vec![0; n];
    read_exact_or_truncated(&mut input, &mut bytes)?;
    let m = decode(&bytes)?;
    let stage = files::TempDir::new(Some(p), ".manager-receive-")?;
    for name in ["OFFLINE-ONLY", DB] {
        let f = m.files.get(name).ok_or(BackupError::rejected(INVALID))?;
        let mut remaining = f.size;
        let mut file = files::create_new_private(&stage.path().join(name))?;
        let mut block = vec![0; 65536];
        while remaining > 0 {
            b.check(DEADLINE)?;
            let want = remaining.min(block.len() as u64) as usize;
            let chunk = block.get_mut(..want).ok_or(BackupError::rejected(INVALID))?;
            read_exact_or_truncated(&mut input, chunk)?;
            file.write_all(chunk)?;
            remaining -= want as u64;
        }
        file.sync_all()?;
    }
    let mut tail = [0; 1];
    ensure(input.read(&mut tail)? == 0, "manager_snapshot_trailing")?;
    write_file(&stage.path().join(MANIFEST), &bytes)?;
    verify(stage.path(), v, &b)?;
    publish(stage.path(), dest, &b)?;
    Ok(m)
}
/// Independent-copy matching-build restore. The destination has precisely the
/// runtime inventory (no manifest); it must not already exist. No Manager open.
pub fn restore(path: &Path, dest: &Path, v: &dyn ManagerVerifier, budget: &Budget) -> Result<ManagerFacts> {
    let b = budget.tightened(Duration::from_secs(30));
    let p = parent(dest, &b)?;
    let m = verify(path, v, &b)?;
    // Canonical after verify: never stage or publish inside the snapshot itself.
    ensure(!p.starts_with(path), "manager_snapshot_destination_inside_source")?;
    let stage = files::TempDir::new(Some(p), ".manager-restore-")?;
    for name in ["OFFLINE-ONLY", DB] {
        let mut out = files::create_new_private(&stage.path().join(name))?;
        let fact = files::copy_checked(
            &path.join(name),
            Some(&mut out),
            if name == DB { MAX_DB } else { 128 },
            &b,
            files::SNAPSHOT_COPY,
        )?;
        ensure(m.files.get(name) == Some(&fact), "manager_snapshot_changed")?;
        out.sync_all()?;
    }
    inventory(stage.path(), false)?;
    ensure(facts(stage.path(), &b)? == m.files, "manager_snapshot_file_fact")?;
    ensure(semantic(stage.path(), v, &b)? == m.facts, "manager_snapshot_semantic_fact")?;
    publish(stage.path(), dest, &b)?;
    Ok(m.facts)
}
#[cfg(test)]
mod tests {
    //! Wave 6T (2026-12-09): the first tests of this module in this crate.
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A fixture verifier: requires a read-only handle, reads every row, and
    /// binds the rows into `checkpoint_sha256`. `build` stands for the build.
    struct V {
        build: String,
    }
    impl V {
        fn new() -> Self {
            V { build: "b".repeat(64) }
        }
    }
    impl ManagerVerifier for V {
        fn verify(&self, db: &mut Db, budget: &Budget) -> Result<ManagerFacts> {
            budget.check(DEADLINE)?;
            ensure(db.is_read_only(), "fixture_writable_handle")?;
            ensure(db.execute("DELETE FROM checkpoint", []).is_err(), "fixture_write_allowed")?;
            let schema: String = db.query_row("SELECT group_concat(sql,';') FROM sqlite_schema", [], |r| r.get(0))?;
            let rows: String =
                db.query_row("SELECT group_concat(v,',') FROM (SELECT v FROM checkpoint ORDER BY v)", [], |r| r.get(0))?;
            Ok(ManagerFacts {
                build: self.build.clone(),
                schema_sha256: spud_proto::digest::sha256_hex(schema.as_bytes()).to_string(),
                checkpoint_sha256: spud_proto::digest::sha256_hex(rows.as_bytes()).to_string(),
            })
        }
    }

    struct Tree {
        _guard: tempfile::TempDir,
        root: PathBuf,
    }
    fn tree() -> Tree {
        let guard =
            tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = std::fs::canonicalize(guard.path()).unwrap();
        Tree { _guard: guard, root }
    }
    fn source(t: &Tree) -> PathBuf {
        let s = t.root.join("source");
        files::make_private_dir(&s).unwrap();
        write_file(&s.join("OFFLINE-ONLY"), MARKER).unwrap();
        let db = spud_store::open_rw(
            &spud_store::DbPath::new(s.join(DB)).unwrap(),
            &spud_store::OpenOptions::python_shared(),
        )
        .unwrap();
        db.execute_batch("CREATE TABLE checkpoint(v TEXT PRIMARY KEY);INSERT INTO checkpoint VALUES('rule-7');").unwrap();
        db.close().unwrap();
        s
    }
    fn names(p: &Path) -> Vec<String> {
        let mut v: Vec<String> =
            std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }
    /// (name, mode, ino, size, mtime_ns, ctime_ns, bytes).
    type Entry = (String, u32, u64, u64, i128, i128, Vec<u8>);
    fn fingerprint(p: &Path) -> Vec<Entry> {
        names(p)
            .into_iter()
            .map(|n| {
                let m = std::fs::symlink_metadata(p.join(&n)).unwrap();
                let s = files::signature(&m);
                let bytes = std::fs::read(p.join(&n)).unwrap();
                (n, m.mode(), s.1, s.2, s.3, s.4, bytes)
            })
            .collect()
    }
    fn budget() -> Budget {
        Budget::after(std::sync::Arc::new(crate::SystemClock), Duration::from_secs(60))
    }

    #[test]
    fn capture_export_receive_restore_round_trip_with_independent_copies() {
        let t = tree();
        let src = source(&t);
        let b = budget();
        let v = V::new();
        let snap = t.root.join("snap");
        let m = capture(&src, &snap, &v, &b).unwrap();
        assert_eq!(names(&snap), vec!["OFFLINE-ONLY", MANIFEST, DB]);
        assert_eq!(verify(&snap, &v, &b).unwrap(), m);
        let mut wire = Vec::new();
        assert_eq!(export(&snap, &mut wire, &v, &b).unwrap(), m);
        let received = t.root.join("received");
        assert_eq!(receive(&mut wire.as_slice(), &received, &v, &b).unwrap(), m);
        let restored = t.root.join("restored");
        assert_eq!(restore(&received, &restored, &v, &b).unwrap(), m.facts);
        assert_eq!(names(&restored), vec!["OFFLINE-ONLY", DB]);
        for name in [DB, "OFFLINE-ONLY"] {
            let paths = [src.join(name), snap.join(name), received.join(name), restored.join(name)];
            let metas: Vec<_> = paths.iter().map(|p| std::fs::symlink_metadata(p).unwrap()).collect();
            for (i, a) in metas.iter().enumerate() {
                assert_eq!(a.nlink(), 1);
                assert_eq!(a.mode() & 0o777, 0o600);
                for c in metas.iter().skip(i + 1) {
                    assert_ne!((a.dev(), a.ino()), (c.dev(), c.ino()));
                }
            }
            // The online backup writes a new file; byte identity starts at the snapshot.
            let snap_bytes = std::fs::read(&paths[1]).unwrap();
            assert!(snap_bytes == std::fs::read(&paths[2]).unwrap(), "{name}: received differs");
            assert!(snap_bytes == std::fs::read(&paths[3]).unwrap(), "{name}: restored differs");
        }
        // The source and the restore agree on every row the verifier reads.
        let mut src_db = sqlite::open_read(&src.join(DB), &b, DEADLINE).unwrap();
        let mut out_db = sqlite::open_untrusted(&restored.join(DB), &b, DEADLINE).unwrap();
        assert_eq!(v.verify(&mut src_db, &b).unwrap(), v.verify(&mut out_db, &b).unwrap());
        drop((src_db, out_db));
        for d in [&snap, &received, &restored] {
            assert_eq!(std::fs::symlink_metadata(d).unwrap().mode() & 0o777, 0o700);
        }
        // No stage directories are left beside the results.
        assert_eq!(names(&t.root), vec!["received", "restored", "snap", "source"]);
    }

    #[test]
    fn verify_and_export_leave_the_snapshot_untouched() {
        let t = tree();
        let src = source(&t);
        let b = budget();
        let v = V::new();
        let snap = t.root.join("snap");
        capture(&src, &snap, &v, &b).unwrap();
        let before = fingerprint(&snap);
        let dir_before = files::signature(&std::fs::symlink_metadata(&snap).unwrap());
        verify(&snap, &v, &b).unwrap();
        export(&snap, &mut Vec::new(), &v, &b).unwrap();
        assert_eq!(fingerprint(&snap), before);
        assert_eq!(files::signature(&std::fs::symlink_metadata(&snap).unwrap()), dir_before);
    }

    #[test]
    fn tampered_manifest_or_bytes_on_the_wire_are_refused_before_publication() {
        let t = tree();
        let src = source(&t);
        let b = budget();
        let v = V::new();
        let snap = t.root.join("snap");
        let m = capture(&src, &snap, &v, &b).unwrap();
        let mut wire = Vec::new();
        export(&snap, &mut wire, &v, &b).unwrap();
        let dest = t.root.join("dest");
        // Same-length substitution keeps the manifest canonical and well formed.
        let real = m.files.get(DB).unwrap().sha256.clone();
        let fake = if real.starts_with('0') { "1" } else { "0" }.repeat(64);
        let at = wire.windows(64).position(|w| w == real.as_bytes()).unwrap();
        let mut tampered = wire.clone();
        tampered[at..at + 64].copy_from_slice(fake.as_bytes());
        assert_eq!(receive(&mut tampered.as_slice(), &dest, &v, &b).unwrap_err().code(), "manager_snapshot_file_fact");
        // A flipped database byte under the honest manifest.
        let mut flipped = wire.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert_eq!(receive(&mut flipped.as_slice(), &dest, &v, &b).unwrap_err().code(), "manager_snapshot_file_fact");
        // Different semantic facts under the right file pins: a mismatched build.
        let other = V { build: "c".repeat(64) };
        assert_eq!(
            receive(&mut wire.as_slice(), &dest, &other, &b).unwrap_err().code(),
            "manager_snapshot_semantic_fact"
        );
        assert_eq!(restore(&snap, &dest, &other, &b).unwrap_err().code(), "manager_snapshot_semantic_fact");
        // Non-canonical manifest bytes (an added space) are refused.
        let mut spaced = wire[..MAGIC.len()].to_vec();
        let len = u32::from_be_bytes(wire[MAGIC.len()..MAGIC.len() + 4].try_into().unwrap()) as usize;
        let manifest = &wire[MAGIC.len() + 4..MAGIC.len() + 4 + len];
        let mut loose = manifest.to_vec();
        loose.insert(1, b' ');
        spaced.extend_from_slice(&(loose.len() as u32).to_be_bytes());
        spaced.extend_from_slice(&loose);
        spaced.extend_from_slice(&wire[MAGIC.len() + 4 + len..]);
        assert!(receive(&mut spaced.as_slice(), &dest, &v, &b).is_err());
        assert_eq!(names(&t.root), vec!["snap", "source"]);
    }

    #[test]
    fn truncated_trailing_and_foreign_streams_are_rejected_inputs() {
        let t = tree();
        let src = source(&t);
        let b = budget();
        let v = V::new();
        let snap = t.root.join("snap");
        capture(&src, &snap, &v, &b).unwrap();
        let mut wire = Vec::new();
        export(&snap, &mut wire, &v, &b).unwrap();
        let dest = t.root.join("dest");
        for cut in [0, 3, MAGIC.len() + 2, MAGIC.len() + 10, wire.len() - 1] {
            let short = &wire[..cut];
            assert_eq!(
                receive(&mut &short[..], &dest, &v, &b).unwrap_err().code(),
                "manager_snapshot_truncated",
                "cut at {cut}"
            );
        }
        let mut long = wire.clone();
        long.push(0);
        assert_eq!(receive(&mut long.as_slice(), &dest, &v, &b).unwrap_err().code(), "manager_snapshot_trailing");
        let mut foreign = wire.clone();
        foreign[0] ^= 1;
        assert_eq!(receive(&mut foreign.as_slice(), &dest, &v, &b).unwrap_err().code(), "manager_snapshot_wire");
        let mut huge = wire[..MAGIC.len()].to_vec();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(receive(&mut huge.as_slice(), &dest, &v, &b).unwrap_err().code(), INVALID);
        assert_eq!(names(&t.root), vec!["snap", "source"]);
    }

    #[test]
    fn restore_or_capture_inside_the_source_is_refused_and_leaves_it_verifiable() {
        let t = tree();
        let src = source(&t);
        let b = budget();
        let v = V::new();
        let snap = t.root.join("snap");
        capture(&src, &snap, &v, &b).unwrap();
        let before = fingerprint(&snap);
        // Before the fix this succeeded, published `inside` into the snapshot,
        // and every later verify of the snapshot failed its inventory.
        assert_eq!(
            restore(&snap, &snap.join("inside"), &v, &b).unwrap_err().code(),
            "manager_snapshot_destination_inside_source"
        );
        assert_eq!(fingerprint(&snap), before);
        verify(&snap, &v, &b).unwrap();
        let src_before = fingerprint(&src);
        assert_eq!(
            capture(&src, &src.join("inside"), &v, &b).unwrap_err().code(),
            "manager_snapshot_destination_inside_source"
        );
        assert_eq!(fingerprint(&src), src_before);
    }

    #[test]
    fn capture_refuses_wal_extra_linked_and_symlinked_sources() {
        let b = budget();
        let v = V::new();
        // WAL-format source: refused before SQLite opens it.
        let t = tree();
        let src = source(&t);
        let db = spud_store::open_rw(
            &spud_store::DbPath::new(src.join(DB)).unwrap(),
            &spud_store::OpenOptions {
                journal_mode: spud_store::JournalMode::Wal,
                ..spud_store::OpenOptions::python_shared()
            },
        )
        .unwrap();
        db.execute("INSERT INTO checkpoint VALUES('rule-8')", []).unwrap();
        db.close().unwrap();
        assert_eq!(
            capture(&src, &t.root.join("dest"), &v, &b).unwrap_err().code(),
            "manager_snapshot_rollback_required"
        );
        assert_eq!(names(&t.root), vec!["source"]);
        // An extra entry (a leftover rollback journal) in the source.
        let t = tree();
        let src = source(&t);
        write_file(&src.join(format!("{DB}-journal")), b"x").unwrap();
        assert_eq!(capture(&src, &t.root.join("dest"), &v, &b).unwrap_err().code(), "manager_snapshot_inventory");
        // A second hard link to the database from outside the source.
        let t = tree();
        let src = source(&t);
        std::fs::hard_link(src.join(DB), t.root.join("other-link")).unwrap();
        assert_eq!(
            capture(&src, &t.root.join("dest"), &v, &b).unwrap_err().code(),
            "manager_snapshot_permissions"
        );
        // A symlinked marker.
        let t = tree();
        let src = source(&t);
        std::fs::remove_file(src.join("OFFLINE-ONLY")).unwrap();
        write_file(&t.root.join("marker"), MARKER).unwrap();
        std::os::unix::fs::symlink(t.root.join("marker"), src.join("OFFLINE-ONLY")).unwrap();
        assert_eq!(
            capture(&src, &t.root.join("dest"), &v, &b).unwrap_err().code(),
            "manager_snapshot_permissions"
        );
        assert!(!t.root.join("dest").exists());
        // A group-readable database.
        let t = tree();
        let src = source(&t);
        std::fs::set_permissions(src.join(DB), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            capture(&src, &t.root.join("dest"), &v, &b).unwrap_err().code(),
            "manager_snapshot_permissions"
        );
        // An existing destination is never replaced.
        let t = tree();
        let src = source(&t);
        files::make_private_dir(&t.root.join("dest")).unwrap();
        assert_eq!(
            capture(&src, &t.root.join("dest"), &v, &b).unwrap_err().code(),
            "manager_snapshot_destination_exists"
        );
        assert!(names(&t.root.join("dest")).is_empty());
    }

    #[test]
    fn a_failing_verifier_publishes_nothing() {
        struct Refuse;
        impl ManagerVerifier for Refuse {
            fn verify(&self, _: &mut Db, _: &Budget) -> Result<ManagerFacts> {
                Err(BackupError::rejected("fixture_unsupported_semantics"))
            }
        }
        let t = tree();
        let src = source(&t);
        let b = budget();
        assert_eq!(
            capture(&src, &t.root.join("dest"), &Refuse, &b).unwrap_err().code(),
            "fixture_unsupported_semantics"
        );
        assert_eq!(names(&t.root), vec!["source"]);
        let expired = Budget::expired(std::sync::Arc::new(crate::SystemClock));
        assert_eq!(capture(&src, &t.root.join("dest"), &V::new(), &expired).unwrap_err().code(), DEADLINE);
        assert_eq!(names(&t.root), vec!["source"]);
    }
}
