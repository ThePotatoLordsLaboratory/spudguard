#![forbid(unsafe_code)]
use spud_backup::{
    BackupError, Budget, files,
    snapshot::{self, FetchObjects, Manifest, SnapshotVerifier},
    wire,
};
use spud_cases::{
    SegmentStore,
    retention::{RetentionOptions, archive_completed},
};
use spud_core::{Ledger, LedgerArchive, WorkQueue, fsutil::Deadline};
use spud_proto::{Map, Value, types::Timestamp};
use spud_store::{Db, DbPath, OpenOptions};
use spudctl::storage_adapters::{CaseQueue, SemanticSnapshotVerifier as Verifier};
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn time(t: f64) -> Timestamp {
    Timestamp::from_secs_f64(t).unwrap()
}
fn db(p: &Path) -> Db {
    spud_store::open_rw(&DbPath::new(p).unwrap(), &OpenOptions::python_shared()).unwrap()
}
fn event(n: i64) -> Map {
    let mut e = spud_proto::map_of([
        ("transport", "tcp".into()),
        ("signature_id", "fixture".into()),
        ("fixture", Value::from(n)),
        ("provenance", "operator_import_unverified".into()),
        ("detector_severity", "high".into()),
        ("observed_at", 1000.into()),
    ]);
    let id = format!("evt-{}", spud_proto::digest::digest_map(&e));
    e.insert("event_id".into(), id.into());
    e
}
struct Fixture {
    root: tempfile::TempDir,
    case: String,
    prepared: String,
    ledger: String,
}
fn fixture(prefix: bool, segmented: bool) -> Fixture {
    let root = dir();
    let mut q = WorkQueue::open(&root.path().join("queue.sqlite"), 100, 3).unwrap();
    let events: Vec<_> = (0..4).map(event).collect();
    q.enqueue_many(&events, time(1000.)).unwrap();
    // Retained attempts/failure counters must survive all copies.
    q.db().execute_batch("UPDATE events SET state='needs_review',attempts=3;INSERT INTO counters VALUES('fixture_historical_failures',17)").unwrap();
    archive_completed(
        &mut CaseQueue(&mut q),
        &root.path().join("archive.sqlite"),
        900000.,
        RetentionOptions::default(),
    )
    .unwrap();
    let mut case = String::new();
    let mut prepared = String::new();
    if segmented {
        let mut s = SegmentStore::open(&root.path().join("archive-segments")).unwrap();
        let f = s.prepare(&root.path().join("archive.sqlite"), 900001., None, Some(1), Some(8 * 1024 * 1024)).unwrap();
        case = f.sha256;
        s.seal(&mut CaseQueue(&mut q), &root.path().join("archive.sqlite"), &case, 900002., None).unwrap();
        prepared = s
            .prepare(&root.path().join("archive.sqlite"), 900003., None, Some(1), Some(8 * 1024 * 1024))
            .unwrap()
            .sha256;
    }
    // Source quarantine is metadata only. It is retained, never operationally acted on.
    q.db().execute_batch("CREATE TABLE source_quarantine(collector_id TEXT NOT NULL,device INTEGER NOT NULL,inode INTEGER NOT NULL,epoch INTEGER NOT NULL,start_offset INTEGER NOT NULL,digest TEXT NOT NULL,reason TEXT NOT NULL,length INTEGER NOT NULL,observed_at REAL NOT NULL,PRIMARY KEY(collector_id,device,inode,epoch,start_offset,digest));").unwrap();
    q.db()
        .execute(
            "INSERT INTO source_quarantine VALUES('fixture',1,2,0,0,?1,'malformed_record',10,1000)",
            ["a".repeat(64)],
        )
        .unwrap();
    drop(q);
    // Add a genuine hot record after segment activation without asking the default
    // queue's deliberately-unwired sealed hook to admit new operational work.
    let hot = event(99);
    let id = hot.get("event_id").unwrap().as_str().unwrap();
    let q = db(&root.path().join("queue.sqlite"));
    q.execute("INSERT INTO events(id,body,body_digest,priority,created,updated,state,attempts) VALUES(?1,?2,?3,75,1000,1000,'pending',0)",rusqlite::params![id,spud_proto::canonical::to_string(&Value::Object(hot.clone())),spud_proto::digest::digest_map(&hot).as_str()]).unwrap();
    drop(q);
    let mut l = Ledger::open(&root.path().join("ledger.sqlite")).unwrap();
    for n in 0..8 {
        l.add("retained", &Value::from(n)).unwrap();
    }
    let mut ledger = String::new();
    if prefix {
        let a = LedgerArchive::open(&mut l, Deadline::NONE).unwrap();
        let p = a.prepare(&mut l, 3, 2, Deadline::NONE).unwrap().unwrap();
        a.seal(&mut l, p.sha256.as_str(), time(900005.), Deadline::NONE).unwrap();
        ledger = p.sha256.to_string();
    }
    l.add("failure", &Value::from("original retained receipt")).unwrap();
    drop(l);
    let op = db(&root.path().join("operator.sqlite"));
    op.execute_batch("CREATE TABLE cases(key TEXT PRIMARY KEY,body TEXT NOT NULL,digest TEXT NOT NULL);CREATE TABLE audit(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL)").unwrap();
    let v = Value::from("original operator receipt");
    let prev = spud_proto::Sha256Hex::zero();
    op.execute(
        "INSERT INTO audit VALUES(1,?1,?2,?3)",
        rusqlite::params![
            spud_proto::canonical::to_string(&v),
            prev.as_str(),
            spud_proto::digest::operator_audit_hash(&v, &prev).as_str()
        ],
    )
    .unwrap();
    op.execute(
        "INSERT INTO cases VALUES('retained',?1,?2)",
        rusqlite::params![spud_proto::canonical::to_string(&v), spud_proto::digest::digest_value(&v).as_str()],
    )
    .unwrap();
    Fixture { root, case, prepared, ledger }
}
fn export(f: &Fixture, version: u8) -> (Vec<u8>, Manifest) {
    let temp = dir();
    let mut bytes = Vec::new();
    let m = snapshot::export(
        &mut bytes,
        f.root.path(),
        temp.path(),
        Some(&f.root.path().join("operator.sqlite")),
        version,
        &Verifier,
        &Budget::default(),
    )
    .unwrap();
    (bytes, m)
}
struct LocalObjects {
    root: PathBuf,
    calls: usize,
    fail: bool,
}
impl FetchObjects for LocalObjects {
    fn fetch(&mut self, ledger: bool, sha: &str, b: &Budget) -> Result<Box<dyn Read>, BackupError> {
        self.calls += 1;
        b.check("fixture_deadline")?;
        if self.fail {
            return Err(BackupError::rejected("fixture_fetch_interrupted"));
        }
        if spud_proto::Sha256Hex::parse(sha).is_err() {
            return Err(BackupError::rejected("fixture_hash"));
        }
        let p =
            self.root.join(if ledger { "ledger-segments" } else { "archive-segments" }).join(format!("{sha}.sqlite"));
        Ok(Box::new(spud_store::fs::open_regular_reader(&p)?))
    }
}
fn fetch(f: &Fixture) -> LocalObjects {
    LocalObjects { root: f.root.path().into(), calls: 0, fail: false }
}
fn independent(a: &Path, b: &Path) {
    let a = a.symlink_metadata().unwrap();
    let b = b.symlink_metadata().unwrap();
    assert_ne!((a.dev(), a.ino()), (b.dev(), b.ino()));
    assert_eq!(b.nlink(), 1);
}
#[test]
fn actual_producers_segmented_v2_v3_and_unsegmented_v3_roundtrip_cache_and_inodes() {
    for (version, segmented, prefix) in [(2, true, false), (3, true, true), (3, false, false)] {
        let f = fixture(prefix, segmented);
        let (bytes, m) = export(&f, version);
        let parent = dir();
        let restore_parent = dir();
        let b = Budget::default();
        let mut get = fetch(&f);
        let snap =
            snapshot::receive(bytes.as_slice(), parent.path(), "snapshot", version, &mut get, &Verifier, &b).unwrap();
        assert_eq!(get.calls, m.parts.len() + m.ledger_parts.as_ref().map_or(0, |p| p.len()));
        let prior = get.calls;
        snapshot::receive(bytes.as_slice(), parent.path(), "reused", version, &mut get, &Verifier, &b).unwrap();
        assert_eq!(get.calls, prior);
        let restored = snapshot::restore(&snap, restore_parent.path(), "restored", &Verifier, &b).unwrap();
        Verifier.verify(&restored, &m, &b).unwrap();
        for name in m.files.keys() {
            let a = snapshot::location(f.root.path(), name).unwrap();
            let s = snapshot::location(&snap, name).unwrap();
            let r = snapshot::location(&restored, name).unwrap();
            independent(&a, &s);
            independent(&s, &r);
            assert_eq!(
                files::copy_checked(&s, None, m.files[name].size, &b, files::SNAPSHOT_COPY).unwrap(),
                files::copy_checked(&r, None, m.files[name].size, &b, files::SNAPSHOT_COPY).unwrap()
            );
        }
        for (ledger, h) in
            m.parts.keys().map(|h| (false, h)).chain(m.ledger_parts.iter().flat_map(|p| p.keys()).map(|h| (true, h)))
        {
            let folder = if ledger { "ledger-segments" } else { "archive-segments" };
            let name = format!("{h}.sqlite");
            independent(&f.root.path().join(folder).join(&name), &snap.join(folder).join(&name));
            independent(&snap.join(folder).join(&name), &restored.join(folder).join(&name));
            independent(
                &parent.path().join(if ledger { ".ledger-objects" } else { ".case-objects" }).join(&name),
                &restored.join(folder).join(&name),
            );
        }
        let q = db(&restored.join("queue.sqlite"));
        assert_eq!(
            q.query_row("SELECT value FROM counters WHERE name='fixture_historical_failures'", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            17
        );
        assert_eq!(q.query_row("SELECT count(*) FROM source_quarantine", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        drop(q);
        let l = Ledger::open_read_only(&restored.join("ledger.sqlite")).unwrap();
        let summary = l.verify(Deadline::NONE).unwrap();
        assert_eq!(summary.seq, 9);
        assert_eq!(summary.prefix_records, if prefix { 3 } else { 0 });
        drop(l);
        assert_eq!(
            snapshot::restore(&snap, restore_parent.path(), "restored", &Verifier, &b).unwrap_err().code(),
            "snapshot_exists"
        );
    }
}
// Build a valid wire envelope from isolated mutated fixture files. This does
// not call the export verifier, letting reception exercise adversarial envelopes.
fn envelope(stage: &Path, m: &Manifest) -> Vec<u8> {
    let mut out = Vec::new();
    let mut gz = wire::gzip_writer(&mut out);
    {
        let mut tar = wire::TarWriter::new(&mut gz);
        tar.append_bytes("manifest.json", &m.encode().unwrap(), &Budget::default()).unwrap();
        for n in m.files.keys() {
            let bytes = spud_store::fs::read_private_file_bounded(
                &snapshot::location(stage, n).unwrap(),
                snapshot::limit(n).unwrap(),
                spud_store::fs::ModeRule::ExactlyOwnerRw,
            )
            .unwrap();
            tar.append_bytes(n, &bytes, &Budget::default()).unwrap();
        }
        tar.finish().unwrap();
    }
    gz.finish().unwrap();
    out
}
fn capture(f: &Fixture) -> (tempfile::TempDir, Manifest) {
    let stage = dir();
    let m = snapshot::capture(
        f.root.path(),
        stage.path(),
        Some(&f.root.path().join("operator.sqlite")),
        3,
        &Budget::default(),
    )
    .unwrap();
    (stage, m)
}
fn repin(stage: &Path, m: &mut Manifest, name: &str) {
    m.files.insert(
        name.into(),
        files::copy_checked(
            &snapshot::location(stage, name).unwrap(),
            None,
            snapshot::limit(name).unwrap(),
            &Budget::default(),
            files::SNAPSHOT_COPY,
        )
        .unwrap(),
    );
}
fn refuse_envelope(f: &Fixture, stage: &Path, m: &Manifest) -> String {
    let parent = dir();
    let mut get = fetch(f);
    let e = snapshot::receive(
        envelope(stage, m).as_slice(),
        parent.path(),
        "bad",
        3,
        &mut get,
        &Verifier,
        &Budget::default(),
    )
    .unwrap_err();
    assert_eq!(get.calls, 0);
    assert!(!parent.path().join("bad").exists());
    assert!(
        std::fs::read_dir(parent.path()).unwrap().all(|p| !p
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".backup-v2-"))
    );
    e.code().into()
}
#[test]
fn invalid_catalog_manifest_and_mutable_stores_refuse_before_any_fetch() {
    for mutation in 0..13 {
        let f = fixture(true, true);
        let (stage, mut m) = capture(&f);
        match mutation {
            0 => {
                m.parts.remove(&f.case);
            }
            1 => {
                m.parts.insert("e".repeat(64), m.parts[&f.case].clone());
            }
            2 => {
                m.parts.get_mut(&f.case).unwrap().records += 1;
            }
            3 => {
                m.parts.get_mut(&f.case).unwrap().content_digest = "f".repeat(64);
            }
            4 => {
                m.ledger_parts.as_mut().unwrap().get_mut(&f.ledger).unwrap().size += 1;
            }
            5 => {
                let c = db(&stage.path().join("archive-segments/catalog.sqlite"));
                c.execute_batch("DROP INDEX single_prepared").unwrap();
                drop(c);
                repin(stage.path(), &mut m, "archive-catalog.sqlite");
            }
            6 => {
                let q = db(&stage.path().join("queue.sqlite"));
                q.execute_batch("CREATE TABLE unknown(retained TEXT)").unwrap();
                drop(q);
                repin(stage.path(), &mut m, "queue.sqlite");
            }
            7 => {
                let q = db(&stage.path().join("queue.sqlite"));
                q.execute_batch("UPDATE source_quarantine SET digest='forged'").unwrap();
                drop(q);
                repin(stage.path(), &mut m, "queue.sqlite");
            }
            8 => {
                let l = db(&stage.path().join("ledger.sqlite"));
                l.execute_batch("UPDATE ledger_head SET seq=99").unwrap();
                drop(l);
                repin(stage.path(), &mut m, "ledger.sqlite");
            }
            9 => {
                let l = db(&stage.path().join("ledger.sqlite"));
                l.execute_batch("DELETE FROM entries WHERE seq=4").unwrap();
                drop(l);
                repin(stage.path(), &mut m, "ledger.sqlite");
            }
            10 => {
                let op = db(&stage.path().join("operator.sqlite"));
                op.execute_batch("UPDATE audit SET hash='forged'").unwrap();
                drop(op);
                repin(stage.path(), &mut m, "operator.sqlite");
            }
            11 => {
                let op = db(&stage.path().join("operator.sqlite"));
                op.execute_batch("UPDATE cases SET digest='forged'").unwrap();
                drop(op);
                repin(stage.path(), &mut m, "operator.sqlite");
            }
            12 => {
                let l = db(&stage.path().join("ledger.sqlite"));
                l.execute_batch("UPDATE entries SET previous='forged' WHERE seq=4").unwrap();
                drop(l);
                repin(stage.path(), &mut m, "ledger.sqlite");
            }
            _ => unreachable!(),
        }
        let reason = refuse_envelope(&f, stage.path(), &m);
        assert!(!reason.is_empty());
    }
}
fn copy_objects(f: &Fixture, stage: &Path, m: &Manifest) {
    if m.ledger_parts.as_ref().is_some_and(|p| !p.is_empty()) {
        files::make_private_dir(&stage.join("ledger-segments")).unwrap();
    }
    for (ledger, h, size) in m
        .parts
        .iter()
        .map(|(h, p)| (false, h, p.size))
        .chain(m.ledger_parts.iter().flat_map(|p| p.iter()).map(|(h, p)| (true, h, p.size)))
    {
        let folder = if ledger { "ledger-segments" } else { "archive-segments" };
        let name = format!("{h}.sqlite");
        let mut out = files::create_new_private(&stage.join(folder).join(&name)).unwrap();
        files::copy_checked(
            &f.root.path().join(folder).join(&name),
            Some(&mut out),
            size,
            &Budget::default(),
            files::SNAPSHOT_COPY,
        )
        .unwrap();
    }
}
fn publish_fixture_manifest(stage: &Path, m: &Manifest) {
    spud_store::fs::write_private_file_atomic(&stage.join("manifest.json"), &m.encode().unwrap()).unwrap();
}
fn restore_refuses(stage: &Path, m: &Manifest, expected: &str) {
    publish_fixture_manifest(stage, m);
    let parent = dir();
    let e = snapshot::restore(stage, parent.path(), "bad", &Verifier, &Budget::default()).unwrap_err();
    assert_eq!(e.code(), expected);
    assert!(!parent.path().join("bad").exists());
    assert_eq!(std::fs::read_dir(parent.path()).unwrap().count(), 0);
}
#[test]
fn missing_forged_markers_and_hot_cold_duplicates_cannot_fetch() {
    for sql in [
        "DELETE FROM archived_events",
        "UPDATE archived_events SET body_digest='forged'",
        "UPDATE archived_events SET archived=archived+1",
        "INSERT INTO archived_events VALUES('missing','forged',1000)",
        "INSERT INTO events(id,body,body_digest,priority,created,updated,state,attempts) SELECT id,body,body_digest,75,created,updated,state,attempts FROM cold.events LIMIT 1",
    ] {
        let f = fixture(true, true);
        let (stage, mut m) = capture(&f);
        let mut q = db(&stage.path().join("queue.sqlite"));
        q.attach(&DbPath::new(stage.path().join("archive.sqlite")).unwrap(), "cold", &OpenOptions::read_only())
            .unwrap();
        q.execute_batch(sql).unwrap();
        drop(q);
        repin(stage.path(), &mut m, "queue.sqlite");
        let reason = refuse_envelope(&f, stage.path(), &m);
        assert!(reason == "snapshot_active_marker_mismatch" || reason == "snapshot_duplicate_event");
    }
}
#[test]
fn prepared_source_and_sealed_duplicates_are_semantically_refused() {
    for mutation in 0..4 {
        let f = fixture(true, true);
        let (stage, mut m) = capture(&f);
        copy_objects(&f, stage.path(), &m);
        match mutation {
            0 => {
                // Keep the prepared object intact but remove its actual source.
                let mut cold = db(&stage.path().join("archive.sqlite"));
                cold.attach(
                    &DbPath::new(stage.path().join("archive-segments").join(format!("{}.sqlite", f.prepared))).unwrap(),
                    "part",
                    &OpenOptions::read_only(),
                )
                .unwrap();
                cold.execute_batch("DELETE FROM main.events WHERE id IN (SELECT id FROM part.events)").unwrap();
                drop(cold);
                let mut q = db(&stage.path().join("queue.sqlite"));
                q.attach(&DbPath::new(stage.path().join("archive.sqlite")).unwrap(), "cold", &OpenOptions::read_only())
                    .unwrap();
                q.execute_batch("DELETE FROM archived_events WHERE id NOT IN (SELECT id FROM cold.events)").unwrap();
                drop(q);
                repin(stage.path(), &mut m, "queue.sqlite");
                repin(stage.path(), &mut m, "archive.sqlite");
                restore_refuses(stage.path(), &m, "snapshot_prepared_source_mismatch");
            }
            1 | 2 => {
                let mut q = db(&stage.path().join("queue.sqlite"));
                q.attach(
                    &DbPath::new(stage.path().join("archive-segments").join(format!("{}.sqlite", f.case))).unwrap(),
                    "part",
                    &OpenOptions::read_only(),
                )
                .unwrap();
                if mutation == 1 {
                    q.execute_batch("INSERT INTO main.events(id,body,body_digest,priority,created,updated,state,attempts) SELECT id,body,body_digest,75,created,updated,state,attempts FROM part.events").unwrap();
                } else {
                    q.attach(
                        &DbPath::new(stage.path().join("archive.sqlite")).unwrap(),
                        "cold",
                        &OpenOptions::python_shared(),
                    )
                    .unwrap();
                    // ATTACH must remain read-only in the verifier; this is an
                    // explicitly corrupt disposable fixture writer.
                    q.execute_batch("INSERT INTO cold.events SELECT * FROM part.events;INSERT INTO main.archived_events SELECT id,body_digest,archived FROM part.events").unwrap();
                }
                drop(q);
                repin(stage.path(), &mut m, "queue.sqlite");
                if mutation == 2 {
                    repin(stage.path(), &mut m, "archive.sqlite");
                }
                restore_refuses(stage.path(), &m, "snapshot_duplicate_event");
            }
            3 => {
                // A second, independently valid object repeats an event from
                // the sealed object. Give it different physical page bytes.
                let p = stage.path().join("archive-segments/new.sqlite");
                let mut part = db(&p);
                part.execute_batch("PRAGMA page_size=8192").unwrap();
                part.execute_batch(spud_cases::segments::EVENTS_SQL).unwrap();
                part.attach(
                    &DbPath::new(stage.path().join("archive-segments").join(format!("{}.sqlite", f.case))).unwrap(),
                    "prior",
                    &OpenOptions::read_only(),
                )
                .unwrap();
                part.execute_batch("INSERT INTO main.events SELECT * FROM prior.events").unwrap();
                drop(part);
                let (h, size) = spud_cases::segments::file_digest(&p, None).unwrap();
                let facts = spud_cases::segments::validate_database(&p, None).unwrap();
                std::fs::rename(&p, stage.path().join("archive-segments").join(format!("{h}.sqlite"))).unwrap();
                assert_ne!(h, f.case);
                let c = db(&stage.path().join("archive-segments/catalog.sqlite"));
                c.execute(
                    "INSERT INTO segments VALUES(?1,?2,?3,?4,900007,900008,'sealed')",
                    rusqlite::params![h, size as i64, facts.records, facts.content_digest],
                )
                .unwrap();
                drop(c);
                m.parts.insert(
                    h,
                    snapshot::CasePart { size, records: facts.records as u64, content_digest: facts.content_digest },
                );
                repin(stage.path(), &mut m, "archive-catalog.sqlite");
                restore_refuses(stage.path(), &m, "snapshot_duplicate_event");
            }
            _ => unreachable!(),
        }
    }
}
#[test]
fn object_facts_corruption_and_missing_objects_never_publish() {
    let f = fixture(true, true);
    let (stage, m) = capture(&f);
    copy_objects(&f, stage.path(), &m);
    let p = stage.path().join("archive-segments").join(format!("{}.sqlite", f.case));
    let fact = &m.parts[&f.case];
    let b = Budget::default();
    for field in 0..3 {
        let mut bad = fact.clone();
        match field {
            0 => bad.size += 1,
            1 => bad.records += 1,
            _ => bad.content_digest = "b".repeat(64),
        };
        assert!(Verifier.verify_object(&p, &f.case, Some(&bad), None, &b).is_err());
    }
    let lp = stage.path().join("ledger-segments").join(format!("{}.sqlite", f.ledger));
    let audit = &m.ledger_parts.as_ref().unwrap()[&f.ledger];
    for field in 0..6 {
        let mut bad = audit.clone();
        match field {
            0 => bad.size += 1,
            1 => bad.records += 1,
            2 => bad.first_seq += 1,
            3 => bad.last_seq += 1,
            4 => bad.previous = "b".repeat(64),
            _ => bad.final_hash = "b".repeat(64),
        };
        assert!(Verifier.verify_object(&lp, &f.ledger, None, Some(&bad), &b).is_err());
    }
    std::fs::remove_file(&p).unwrap();
    assert!(Verifier.verify(stage.path(), &m, &b).is_err());
    let parent = dir();
    publish_fixture_manifest(stage.path(), &m);
    assert!(snapshot::restore(stage.path(), parent.path(), "missing", &Verifier, &b).is_err());
    assert!(!parent.path().join("missing").exists());
    let (bytes, _) = export(&f, 3);
    let mut get = fetch(&f);
    get.fail = true;
    let parent = dir();
    assert_eq!(
        snapshot::receive(bytes.as_slice(), parent.path(), "interrupted", 3, &mut get, &Verifier, &b)
            .unwrap_err()
            .code(),
        "fixture_fetch_interrupted"
    );
    assert!(!parent.path().join("interrupted").exists());
    // A corrupt object is fetched by the original expected identity, never
    // accepted by recomputing a replacement green digest.
    let corrupt = db(&f.root.path().join("archive-segments").join(format!("{}.sqlite", f.case)));
    corrupt.execute("UPDATE events SET attempts=attempts+1", []).unwrap();
    drop(corrupt);
    let mut get = fetch(&f);
    assert!(snapshot::receive(bytes.as_slice(), parent.path(), "corrupt", 3, &mut get, &Verifier, &b).is_err());
    assert!(!parent.path().join("corrupt").exists());
}
#[test]
fn corrupt_reused_cache_refuses_without_fetching_or_replacing_originals() {
    let f = fixture(true, true);
    let (bytes, _) = export(&f, 3);
    let parent = dir();
    let mut get = fetch(&f);
    let b = Budget::default();
    let accepted = snapshot::receive(bytes.as_slice(), parent.path(), "accepted", 3, &mut get, &Verifier, &b).unwrap();
    let calls = get.calls;
    let cache = parent.path().join(".case-objects").join(format!("{}.sqlite", f.case));
    let c = db(&cache);
    c.execute("UPDATE events SET attempts=42", []).unwrap();
    drop(c);
    let before = files::copy_checked(&cache, None, 256 * 1024 * 1024, &b, files::SNAPSHOT_COPY).unwrap();
    assert!(snapshot::receive(bytes.as_slice(), parent.path(), "bad-cache", 3, &mut get, &Verifier, &b).is_err());
    assert_eq!(get.calls, calls);
    assert!(!parent.path().join("bad-cache").exists());
    assert!(accepted.exists());
    assert_eq!(files::copy_checked(&cache, None, 256 * 1024 * 1024, &b, files::SNAPSHOT_COPY).unwrap(), before);
}
#[test]
fn crc_truncation_deadline_unknown_link_mode_existing_dest_and_v1_refusals() {
    let f = fixture(true, true);
    let (bytes, m) = export(&f, 3);
    let b = Budget::default();
    let mut damaged = bytes.clone();
    let n = damaged.len();
    damaged[n - 8] ^= 1;
    for input in [damaged.as_slice(), bytes.get(..bytes.len() / 2).unwrap()] {
        let p = dir();
        let mut get = fetch(&f);
        assert!(snapshot::receive(input, p.path(), "bad", 3, &mut get, &Verifier, &b).is_err());
        assert_eq!(get.calls, 0);
        assert!(!p.path().join("bad").exists());
    }
    let p = dir();
    let mut get = fetch(&f);
    assert!(
        snapshot::receive(
            bytes.as_slice(),
            p.path(),
            "expired",
            3,
            &mut get,
            &Verifier,
            &Budget::expired(std::sync::Arc::new(spud_backup::SystemClock))
        )
        .is_err()
    );
    assert_eq!(get.calls, 0);
    let (stage, _) = capture(&f);
    copy_objects(&f, stage.path(), &m);
    publish_fixture_manifest(stage.path(), &m);
    let unknown = stage.path().join("unknown");
    spud_store::fs::write_private_file_atomic(&unknown, b"retained").unwrap();
    restore_refuses(stage.path(), &m, "snapshot_unreferenced_member");
    std::fs::remove_file(&unknown).unwrap();
    let object = stage.path().join("archive-segments").join(format!("{}.sqlite", f.case));
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(snapshot::restore(stage.path(), p.path(), "mode", &Verifier, &b).is_err());
    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o600)).unwrap();
    let target = stage.path().join("original");
    std::fs::rename(&object, &target).unwrap();
    std::os::unix::fs::symlink(&target, &object).unwrap();
    assert!(snapshot::restore(stage.path(), p.path(), "link", &Verifier, &b).is_err());
    for name in ["../escape", "/absolute", "a/b", ""] {
        let mut get = fetch(&f);
        assert!(snapshot::receive(bytes.as_slice(), p.path(), name, 3, &mut get, &Verifier, &b).is_err());
        assert_eq!(get.calls, 0);
    }
    let temp = dir();
    assert_eq!(
        spud_backup::export::export_snapshot(Vec::new(), f.root.path(), temp.path(), None, &b).unwrap_err().code(),
        "segmented_backup_not_supported"
    );
    let plain = fixture(false, false);
    let mut v1 = Vec::new();
    spud_backup::export::export_snapshot(&mut v1, plain.root.path(), temp.path(), None, &b).unwrap();
    let v1parent = dir();
    let accepted = spud_backup::bundle::receive_bundle(v1.as_slice(), v1parent.path(), "v1", &b).unwrap();
    spud_backup::archive::restore_snapshot(&accepted, v1parent.path(), "v1-restore", &b).unwrap();
    let prefix = fixture(true, false);
    assert_eq!(
        spud_backup::export::export_snapshot(Vec::new(), prefix.root.path(), temp.path(), None, &b).unwrap_err().code(),
        "ledger_prefix_backup_not_supported"
    );
    assert_eq!(
        snapshot::export(Vec::new(), prefix.root.path(), temp.path(), None, 2, &Verifier, &b).unwrap_err().code(),
        "ledger_prefix_backup_not_supported"
    );
}
#[test]
fn ledger_prefix_roll_gap_overlap_and_tail_truncation_refuse_with_zero_fetches() {
    for sql in [
        "DELETE FROM ledger_parts",
        "UPDATE ledger_parts SET first_seq=2",
        "UPDATE ledger_parts SET last_seq=last_seq+1",
        "DELETE FROM entries WHERE seq=9",
        "UPDATE entries SET seq=3 WHERE seq=4",
        "UPDATE ledger_head SET hash=printf('%064d',0)",
    ] {
        let f = fixture(true, true);
        let (stage, mut m) = capture(&f);
        let l = db(&stage.path().join("ledger.sqlite"));
        l.execute_batch(sql).unwrap();
        drop(l);
        repin(stage.path(), &mut m, "ledger.sqlite");
        assert!(!refuse_envelope(&f, stage.path(), &m).is_empty());
    }
}
#[test]
fn full_cache_and_unregistered_crash_stage_refuse_without_cleaning_evidence() {
    let f = fixture(true, true);
    let (bytes, _) = export(&f, 3);
    let parent = dir();
    let cache = parent.path().join(".case-objects");
    files::make_private_dir(&cache).unwrap();
    // Fill only bounded metadata slots; no large allocation or stress workload.
    for i in 0..128 {
        spud_store::fs::write_private_file_atomic(&cache.join(format!("{i:064x}.sqlite")), b"retained-fixture")
            .unwrap();
    }
    let mut get = fetch(&f);
    assert_eq!(
        snapshot::receive(bytes.as_slice(), parent.path(), "full", 3, &mut get, &Verifier, &Budget::default())
            .unwrap_err()
            .code(),
        "snapshot_cache_limit"
    );
    assert_eq!(get.calls, 0);
    assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 128);
    assert!(!parent.path().join("full").exists());
    // Crash leftovers have no registered recovery authority. Preserve and refuse.
    let left = parent.path().join(".backup-v2-original");
    files::make_private_dir(&left).unwrap();
    spud_store::fs::write_private_file_atomic(&left.join("original-receipt"), b"retained").unwrap();
    let mut get = fetch(&f);
    assert!(
        snapshot::receive(bytes.as_slice(), parent.path(), "still-full", 3, &mut get, &Verifier, &Budget::default())
            .is_err()
    );
    assert!(left.join("original-receipt").exists());
}
#[test]
fn unknown_duplicate_and_link_wire_members_are_refused_before_fetch() {
    use std::io::Write;
    let f = fixture(true, true);
    let (stage, m) = capture(&f);
    for kind in 0..3 {
        let mut raw = Vec::new();
        {
            let mut tar = wire::TarWriter::new(&mut raw);
            tar.append_bytes("manifest.json", &m.encode().unwrap(), &Budget::default()).unwrap();
            tar.append_bytes(if kind == 0 { "unknown" } else { "manifest.json" }, b"x", &Budget::default()).unwrap();
            tar.finish().unwrap();
        }
        if kind == 2 {
            // A link is refused by the strict tar parser; repair its checksum
            // so this specifically tests member type rather than corrupt framing.
            let second = 512 + (m.encode().unwrap().len().div_ceil(512)) * 512;
            let h = raw.get_mut(second..second + 512).unwrap();
            h[156] = b'2';
            h[148..156].fill(b' ');
            let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        }
        let mut gz = wire::gzip_writer(Vec::new());
        gz.write_all(&raw).unwrap();
        let bytes = gz.finish().unwrap();
        let parent = dir();
        let mut get = fetch(&f);
        assert!(
            snapshot::receive(bytes.as_slice(), parent.path(), "bad-wire", 3, &mut get, &Verifier, &Budget::default())
                .is_err()
        );
        assert_eq!(get.calls, 0);
        assert!(!parent.path().join("bad-wire").exists());
    }
    // Catalog file existence is mandatory; expected manifest values cannot
    // synthesize the absent catalog into a successful envelope proof.
    std::fs::remove_file(stage.path().join("archive-segments/catalog.sqlite")).unwrap();
    assert!(Verifier.verify_envelope(stage.path(), &m, &Budget::default()).is_err());
}
#[test]
fn short_long_wrong_and_interrupted_object_readers_never_publish_and_partial_cache_reuses() {
    struct FaultFetch {
        inner: LocalObjects,
        fault: u8,
    }
    struct Interrupt {
        inner: Box<dyn Read>,
        remaining: usize,
    }
    impl Read for Interrupt {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Err(std::io::Error::other("fixture_interrupted"));
            }
            let n = out.len().min(self.remaining);
            let n = self.inner.read(&mut out[..n])?;
            self.remaining -= n;
            Ok(n)
        }
    }
    impl FetchObjects for FaultFetch {
        fn fetch(&mut self, ledger: bool, sha: &str, b: &Budget) -> Result<Box<dyn Read>, BackupError> {
            let reader = self.inner.fetch(ledger, sha, b)?;
            let size = std::fs::symlink_metadata(
                self.inner
                    .root
                    .join(if ledger { "ledger-segments" } else { "archive-segments" })
                    .join(format!("{sha}.sqlite")),
            )?
            .len();
            Ok(match self.fault {
                0 => Box::new(reader.take(size - 1)),
                1 => Box::new(reader.chain(std::io::Cursor::new(vec![1]))),
                2 => Box::new(std::io::Cursor::new(vec![0; size as usize])),
                _ => Box::new(Interrupt { inner: reader, remaining: 100 }),
            })
        }
    }
    let f = fixture(true, true);
    let (bytes, m) = export(&f, 3);
    let b = Budget::default();
    for fault in 0..4 {
        let parent = dir();
        let mut get = FaultFetch { inner: fetch(&f), fault };
        assert!(snapshot::receive(bytes.as_slice(), parent.path(), "bad", 3, &mut get, &Verifier, &b).is_err());
        assert!(!parent.path().join("bad").exists());
        assert!(
            std::fs::read_dir(parent.path()).unwrap().all(|p| !p
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".backup-v2-"))
        );
    }
    struct StopSecond(LocalObjects);
    impl FetchObjects for StopSecond {
        fn fetch(&mut self, l: bool, h: &str, b: &Budget) -> Result<Box<dyn Read>, BackupError> {
            if self.0.calls == 1 {
                self.0.calls += 1;
                Err(BackupError::rejected("fixture_interrupted_second"))
            } else {
                self.0.fetch(l, h, b)
            }
        }
    }
    let parent = dir();
    let mut stopped = StopSecond(fetch(&f));
    assert!(snapshot::receive(bytes.as_slice(), parent.path(), "partial", 3, &mut stopped, &Verifier, &b).is_err());
    assert!(!parent.path().join("partial").exists());
    let mut get = fetch(&f);
    let accepted = snapshot::receive(bytes.as_slice(), parent.path(), "complete", 3, &mut get, &Verifier, &b).unwrap();
    assert_eq!(get.calls, m.parts.len() + m.ledger_parts.as_ref().unwrap().len() - 1);
    Verifier.verify(&accepted, &m, &b).unwrap();
}
#[test]
fn self_pinned_corrupt_objects_and_valid_but_changed_prepared_rows_refuse() {
    let f = fixture(true, true);
    let (stage, mut m) = capture(&f);
    copy_objects(&f, stage.path(), &m);
    let b = Budget::default();
    let old = stage.path().join("archive-segments").join(format!("{}.sqlite", f.prepared));
    let p = db(&old);
    p.execute("UPDATE events SET attempts=attempts+1", []).unwrap();
    drop(p);
    let new = files::copy_checked(&old, None, 256 * 1024 * 1024, &b, files::SNAPSHOT_COPY).unwrap();
    let mut facts = m.parts[&f.prepared].clone();
    facts.size = new.size;
    assert_eq!(
        Verifier.verify_object(&old, &new.sha256, Some(&facts), None, &b).unwrap_err().code(),
        "segment_record_integrity"
    );
    // Repair the row's own record digest, leaving a fully valid immutable
    // object whose row no longer equals the actual prepared source.
    let p = db(&old);
    let row = spud_cases::sql::query_one(&p, "SELECT * FROM events", []).unwrap().unwrap();
    let mut record = spud_cases::segments::record_map(&row).unwrap();
    record.remove("record_digest");
    let digest = spud_proto::digest::digest_map(&record);
    p.execute("UPDATE events SET record_digest=?1", [digest.as_str()]).unwrap();
    drop(p);
    let (hash, size) = spud_cases::segments::file_digest(&old, None).unwrap();
    let actual = spud_cases::segments::validate_database(&old, None).unwrap();
    let c = db(&stage.path().join("archive-segments/catalog.sqlite"));
    c.execute(
        "UPDATE segments SET sha256=?1,bytes=?2,content_digest=?3 WHERE sha256=?4",
        rusqlite::params![hash, size as i64, actual.content_digest, f.prepared],
    )
    .unwrap();
    drop(c);
    std::fs::rename(&old, stage.path().join("archive-segments").join(format!("{hash}.sqlite"))).unwrap();
    m.parts.remove(&f.prepared);
    m.parts.insert(
        hash,
        snapshot::CasePart { size, records: actual.records as u64, content_digest: actual.content_digest },
    );
    repin(stage.path(), &mut m, "archive-catalog.sqlite");
    restore_refuses(stage.path(), &m, "snapshot_prepared_source_mismatch");
}
#[test]
fn unsegmented_missing_recorded_head_and_malformed_quarantine_schema_refuse() {
    let f = fixture(false, false);
    let (stage, mut m) = capture(&f);
    let l = db(&stage.path().join("ledger.sqlite"));
    l.execute_batch("DROP TABLE ledger_head").unwrap();
    drop(l);
    repin(stage.path(), &mut m, "ledger.sqlite");
    assert_eq!(refuse_envelope(&f, stage.path(), &m), "ledger_head_missing");
    let (stage, mut m) = capture(&f);
    let q = db(&stage.path().join("queue.sqlite"));
    q.execute_batch("ALTER TABLE source_quarantine RENAME COLUMN digest TO untrusted_digest").unwrap();
    drop(q);
    repin(stage.path(), &mut m, "queue.sqlite");
    assert_eq!(refuse_envelope(&f, stage.path(), &m), "snapshot_mutable_schema");
}

// Regressions. Only temporary, real-producer fixture data.
#[test]
fn review_sir01_duplicate_ids_inside_sealed_object_must_refuse() {
    let f = fixture(true, true);
    let (stage, mut m) = capture(&f);
    copy_objects(&f, stage.path(), &m);
    Verifier.verify(stage.path(), &m, &Budget::default()).unwrap();
    let old = stage.path().join("archive-segments").join(format!("{}.sqlite", f.case));
    let part = db(&old);
    part.execute_batch("ALTER TABLE events RENAME TO old_events; CREATE TABLE events AS SELECT * FROM old_events; INSERT INTO events SELECT * FROM old_events; DROP TABLE old_events;").unwrap();
    drop(part);
    // Pin actual bytes, size, record count and content hash, so this probes the
    // semantic uniqueness rule, not a stale manifest/hash.
    let fact =
        files::copy_checked(&old, None, spud_cases::segments::MAX_BYTES, &Budget::default(), files::SNAPSHOT_COPY)
            .unwrap();
    let mut chain = spud_proto::digest::ContentChain::new();
    let part = db(&old);
    let (id, digest): (String, String) =
        part.query_row("SELECT id,record_digest FROM events LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(part.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
    assert_eq!(part.query_row("SELECT count(DISTINCT id) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    drop(part);
    let digest = spud_proto::Sha256Hex::parse(&digest).unwrap();
    chain.push(&id, &digest);
    chain.push(&id, &digest);
    let content = chain.finish().to_string();
    let new = stage.path().join("archive-segments").join(format!("{}.sqlite", fact.sha256));
    std::fs::rename(&old, &new).unwrap();
    let cat = db(&stage.path().join("archive-segments/catalog.sqlite"));
    cat.execute(
        "UPDATE segments SET sha256=?1,bytes=?2,records=2,content_digest=?3 WHERE sha256=?4",
        rusqlite::params![fact.sha256, fact.size as i64, content, f.case],
    )
    .unwrap();
    drop(cat);
    m.parts.remove(&f.case);
    m.parts.insert(fact.sha256.clone(), snapshot::CasePart { size: fact.size, records: 2, content_digest: content });
    repin(stage.path(), &mut m, "archive-catalog.sqlite");
    publish_fixture_manifest(stage.path(), &m);
    review_retain(stage.path(), &m, "SIR-01");
    let parent = dir();
    let result = snapshot::restore(stage.path(), parent.path(), "duplicates", &Verifier, &Budget::default());
    if result.is_ok() {
        println!("SIR-01: published immutable object with rows=2 distinct_ids=1, sha={}", fact.sha256);
    }
    assert!(result.is_err(), "SIR-01 duplicate event IDs inside one immutable case object were published");
}

#[test]
fn review_sir02_mutable_counter_schema_must_refuse_before_fetch() {
    let f = fixture(true, true);
    let (stage, mut m) = capture(&f);
    Verifier.verify_envelope(stage.path(), &m, &Budget::default()).unwrap();
    let q = db(&stage.path().join("queue.sqlite"));
    q.execute_batch("ALTER TABLE counters RENAME TO old_counters; CREATE TABLE counters(name TEXT,value INTEGER); INSERT INTO counters SELECT * FROM old_counters; DROP TABLE old_counters;").unwrap();
    // Same names/order/row values; removed only the producer's PRIMARY KEY.
    assert!(q.execute("INSERT INTO counters VALUES('fixture_historical_failures',0) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value", []).is_err());
    drop(q);
    repin(stage.path(), &mut m, "queue.sqlite");
    let parent = dir();
    let mut get = LocalObjects { root: f.root.path().into(), calls: 0, fail: true };
    review_retain(stage.path(), &m, "SIR-02");
    let result = snapshot::receive(
        envelope(stage.path(), &m).as_slice(),
        parent.path(),
        "wrong-schema",
        3,
        &mut get,
        &Verifier,
        &Budget::default(),
    );
    println!("SIR-02: fetch_calls={} result={:?}", get.calls, result.as_ref().err().map(|e| e.code()));
    assert_eq!(get.calls, 0, "SIR-02 schema lacking counter uniqueness reached object fetch");
    assert_eq!(result.unwrap_err().code(), "snapshot_mutable_schema");
}

#[test]
fn review_sir03_prepared_catalog_sealed_timestamp_must_refuse_before_fetch() {
    let f = fixture(true, true);
    let (stage, mut m) = capture(&f);
    Verifier.verify_envelope(stage.path(), &m, &Budget::default()).unwrap();
    let cat = db(&stage.path().join("archive-segments/catalog.sqlite"));
    cat.execute("UPDATE segments SET sealed=900004 WHERE phase='prepared'", []).unwrap();
    drop(cat);
    repin(stage.path(), &mut m, "archive-catalog.sqlite");
    let parent = dir();
    let mut get = LocalObjects { root: f.root.path().into(), calls: 0, fail: true };
    review_retain(stage.path(), &m, "SIR-03");
    let result = snapshot::receive(
        envelope(stage.path(), &m).as_slice(),
        parent.path(),
        "phase-conflict",
        3,
        &mut get,
        &Verifier,
        &Budget::default(),
    );
    println!("SIR-03: fetch_calls={} result={:?}", get.calls, result.as_ref().err().map(|e| e.code()));
    assert_eq!(get.calls, 0, "SIR-03 contradictory phase/timestamp reached object fetch");
    assert!(result.is_err());
}

fn review_retain(stage: &Path, m: &Manifest, label: &str) {
    let Some(root) = std::env::var_os("SPUD_REVIEW_FIXTURE_DIR") else { return };
    let parent = PathBuf::from(root);
    files::ensure_dir(&parent).unwrap();
    let dest = parent.join(label);
    files::make_private_dir(&dest).unwrap();
    let raw = envelope(stage, m);
    spud_store::fs::write_private_file_atomic(&dest.join("envelope.tar.gz"), &raw).unwrap();
    spud_store::fs::write_private_file_atomic(&dest.join("manifest.json"), &m.encode().unwrap()).unwrap();
    println!(
        "{label}: envelope_sha256={} manifest_sha256={}",
        spud_proto::digest::sha256_hex(&raw),
        spud_proto::digest::sha256_hex(&m.encode().unwrap())
    );
    for (ledger, hash, size) in m
        .parts
        .iter()
        .map(|(h, p)| (false, h, p.size))
        .chain(m.ledger_parts.iter().flat_map(|p| p.iter()).map(|(h, p)| (true, h, p.size)))
    {
        let path =
            stage.join(if ledger { "ledger-segments" } else { "archive-segments" }).join(format!("{hash}.sqlite"));
        if path.exists() {
            let mut out = files::create_new_private(&dest.join(format!("{hash}.sqlite"))).unwrap();
            let fact =
                files::copy_checked(&path, Some(&mut out), size, &Budget::default(), files::SNAPSHOT_COPY).unwrap();
            assert_eq!(&fact.sha256, hash);
        }
    }
}

fn complete_operator_schema(stage: &Path) {
    let op = db(&stage.join("operator.sqlite"));
    // The existing fixture already has canonical cases/audit. These remaining
    // schemas are from OperatorStore's independently maintained producer.
    op.execute_batch(
        "CREATE TABLE tickets(hash TEXT PRIMARY KEY,actor TEXT NOT NULL,expires REAL NOT NULL);
        CREATE TABLE sessions(hash TEXT PRIMARY KEY,actor TEXT NOT NULL,csrf TEXT NOT NULL,expires REAL NOT NULL);
        CREATE TABLE operations(id TEXT PRIMARY KEY,actor TEXT NOT NULL,body_hash TEXT NOT NULL,result TEXT NOT NULL);
        CREATE TABLE retry_requests(id TEXT PRIMARY KEY,event_id TEXT NOT NULL,state TEXT NOT NULL,
            body_digest TEXT NOT NULL,attempts INTEGER NOT NULL,previous_result TEXT,created REAL NOT NULL,
            finished REAL,reason TEXT);",
    )
    .unwrap();
}

fn rebuild_fixture_table(db: &Db, table: &str, ddl: &str) {
    // All identifiers/DDL come from fixed temporary test producers. Retain every
    // row/value while changing only the schema contract being tested.
    db.execute_batch(&format!(
        "ALTER TABLE {table} RENAME TO fixture_old;
        {ddl}; INSERT INTO {table} SELECT * FROM fixture_old; DROP TABLE fixture_old;"
    ))
    .unwrap();
    if table == "events" {
        db.execute_batch("CREATE INDEX queue_state ON events(state,priority DESC,created)").unwrap();
    }
}

#[test]
fn every_supported_mutable_table_requires_its_exact_key_and_constraints_before_fetch() {
    for (member, table) in [
        ("queue.sqlite", "events"),
        ("queue.sqlite", "counters"),
        ("queue.sqlite", "archived_events"),
        ("queue.sqlite", "notifications"),
        ("queue.sqlite", "notification_counters"),
        ("queue.sqlite", "notification_attempts"),
        ("queue.sqlite", "source_quarantine"),
        ("operator.sqlite", "tickets"),
        ("operator.sqlite", "sessions"),
        ("operator.sqlite", "cases"),
        ("operator.sqlite", "audit"),
        ("operator.sqlite", "operations"),
        ("operator.sqlite", "retry_requests"),
    ] {
        for mutation in ["key", "nullability", "type"] {
            let f = fixture(true, true);
            let (stage, mut m) = capture(&f);
            complete_operator_schema(stage.path());
            repin(stage.path(), &mut m, "operator.sqlite");
            Verifier.verify_envelope(stage.path(), &m, &Budget::default()).unwrap();
            let q = db(&stage.path().join(member));
            let ddl: String =
                q.query_row("SELECT sql FROM sqlite_schema WHERE name=?1", [table], |r| r.get(0)).unwrap();
            let changed = match mutation {
                "key" => ddl.replace("PRIMARY KEY AUTOINCREMENT", "UNIQUE").replace("PRIMARY KEY", "UNIQUE"),
                "nullability" => ddl.replacen(" NOT NULL", "", 1),
                "type" => ddl.replacen("TEXT", "BLOB", 1),
                _ => unreachable!(),
            };
            assert_ne!(changed, ddl, "{table}/{mutation}");
            rebuild_fixture_table(&q, table, &changed);
            drop(q);
            repin(stage.path(), &mut m, member);
            assert_eq!(refuse_envelope(&f, stage.path(), &m), "snapshot_mutable_schema", "{table}/{mutation}");
        }
    }
}

#[test]
fn mutable_named_indexes_defaults_and_generated_columns_refuse_before_fetch() {
    for change in [
        "DROP INDEX queue_state",
        "DROP INDEX queue_state;CREATE INDEX queue_state ON events(state,priority ASC,created)",
        "DROP INDEX queue_state;CREATE UNIQUE INDEX queue_state ON events(state,priority DESC,created)",
        "DROP INDEX queue_state;CREATE INDEX queue_state ON events(state,priority DESC,created) WHERE state='pending'",
        "DROP INDEX queue_state;CREATE INDEX queue_state ON events(lower(state),priority DESC,created)",
        "ALTER TABLE counters ADD COLUMN hidden_value INTEGER GENERATED ALWAYS AS (value) VIRTUAL",
    ] {
        let f = fixture(true, true);
        let (stage, mut m) = capture(&f);
        let q = db(&stage.path().join("queue.sqlite"));
        q.execute_batch(change).unwrap();
        drop(q);
        repin(stage.path(), &mut m, "queue.sqlite");
        assert_eq!(refuse_envelope(&f, stage.path(), &m), "snapshot_mutable_schema");
    }
    for table in ["events", "notifications"] {
        let f = fixture(true, true);
        let (stage, mut m) = capture(&f);
        let q = db(&stage.path().join("queue.sqlite"));
        let ddl: String = q.query_row("SELECT sql FROM sqlite_schema WHERE name=?1", [table], |r| r.get(0)).unwrap();
        let changed = ddl.replace("DEFAULT 0", "DEFAULT 1");
        assert_ne!(changed, ddl);
        rebuild_fixture_table(&q, table, &changed);
        drop(q);
        repin(stage.path(), &mut m, "queue.sqlite");
        assert_eq!(refuse_envelope(&f, stage.path(), &m), "snapshot_mutable_schema");
    }
}

#[test]
fn immutable_archive_requires_actual_producer_constraints_and_no_hidden_columns() {
    for change in ["key", "nullable", "generated", "extra_index"] {
        let f = fixture(false, false);
        let path = f.root.path().join("archive.sqlite");
        let q = db(&path);
        if change == "generated" {
            q.execute_batch("ALTER TABLE events ADD COLUMN hidden_body TEXT GENERATED ALWAYS AS (body) VIRTUAL")
                .unwrap();
        } else if change == "extra_index" {
            q.execute_batch("CREATE INDEX unexpected ON events(id)").unwrap();
        } else {
            let ddl: String =
                q.query_row("SELECT sql FROM sqlite_schema WHERE name='events'", [], |r| r.get(0)).unwrap();
            let changed =
                if change == "key" { ddl.replace("PRIMARY KEY", "UNIQUE") } else { ddl.replacen(" NOT NULL", "", 1) };
            // Cold archives have no hot queue index.
            q.execute_batch(&format!("ALTER TABLE events RENAME TO fixture_old;{changed};INSERT INTO events SELECT * FROM fixture_old;DROP TABLE fixture_old")).unwrap();
        }
        drop(q);
        assert_eq!(spud_cases::segments::validate_database(&path, None).unwrap_err().code(), "segment_schema");
    }
}

#[test]
fn catalog_phase_timestamp_contradictions_refuse_before_fetch() {
    for change in [
        "UPDATE segments SET sealed=NULL WHERE phase='sealed'",
        "UPDATE segments SET sealed=-1 WHERE phase='sealed'",
        "UPDATE segments SET sealed=1e999 WHERE phase='sealed'",
        "UPDATE segments SET sealed=0 WHERE phase='prepared'",
    ] {
        let f = fixture(true, true);
        let (stage, mut m) = capture(&f);
        let q = db(&stage.path().join("archive-segments/catalog.sqlite"));
        q.execute_batch(change).unwrap();
        drop(q);
        repin(stage.path(), &mut m, "archive-catalog.sqlite");
        assert_eq!(refuse_envelope(&f, stage.path(), &m), "segment_catalog_schema");
    }
}

#[test]
fn thirty_day_fake_clock_retention_archive_restore_preserves_evidence_and_failures() {
    use spud_backup::budget::Clock;
    use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
    struct Manual(AtomicU64);
    impl Clock for Manual {
        fn monotonic(&self) -> std::time::Duration { std::time::Duration::from_secs(self.0.load(Ordering::SeqCst)) }
        fn wall(&self) -> f64 { self.0.load(Ordering::SeqCst) as f64 }
    }
    let f = fixture(false, false);
    let clock = Arc::new(Manual(AtomicU64::new(1000)));
    let budget = Budget::unbounded(clock.clone());
    let mut queue = WorkQueue::open(&f.root.path().join("queue.sqlite"), 100, 3).unwrap();
    queue.db().execute_batch("UPDATE events SET state='needs_review',attempts=5").unwrap();
    let options = || RetentionOptions { age_seconds: 30*86400, ..RetentionOptions::default() };
    archive_completed(&mut CaseQueue(&mut queue), &f.root.path().join("archive.sqlite"), budget.wall(), options()).unwrap();
    assert_eq!(queue.db().query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    clock.0.store(1000+30*86400+1, Ordering::SeqCst);
    archive_completed(&mut CaseQueue(&mut queue), &f.root.path().join("archive.sqlite"), budget.wall(), options()).unwrap();
    assert_eq!(queue.db().query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    drop(queue);
    let temp = dir(); let parent = dir(); let restore_parent = dir();
    let mut bytes = Vec::new();
    let manifest = snapshot::export(&mut bytes, f.root.path(), temp.path(), Some(&f.root.path().join("operator.sqlite")), 3, &Verifier, &budget).unwrap();
    let snap = snapshot::receive(bytes.as_slice(), parent.path(), "aged", 3, &mut fetch(&f), &Verifier, &budget).unwrap();
    let restored = snapshot::restore(&snap, restore_parent.path(), "isolated", &Verifier, &budget).unwrap();
    Verifier.verify(&restored, &manifest, &budget).unwrap();
    let cold = db(&restored.join("archive.sqlite"));
    assert_eq!(cold.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0)).unwrap(), 5);
    assert_eq!(cold.query_row("SELECT attempts FROM events WHERE attempts=5", [], |r| r.get::<_, i64>(0)).unwrap(), 5);
    let hot = db(&restored.join("queue.sqlite"));
    assert_eq!(hot.query_row("SELECT value FROM counters WHERE name='fixture_historical_failures'", [], |r| r.get::<_, i64>(0)).unwrap(), 17);
    independent(&f.root.path().join("archive.sqlite"), &restored.join("archive.sqlite"));
}
