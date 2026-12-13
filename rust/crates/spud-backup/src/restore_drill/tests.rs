//! Real archives in temporary directories: exported, restored, checked and judged by posture.

use super::*;
use crate::budget::Clock;
use crate::posture::{
    Assurance, BackupPosture, Check, CheckState, EvaluationClock, Finding, MaxAges, PostureState, Reason, TrustDomain,
    evaluate,
};
use crate::{export, wire};
use spud_store::{DbPath, OpenOptions};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

// ---------------------------------------------------------------- fixtures

/// A fixed wall clock; every deadline check runs the hook.
struct Hooked<F>(Mutex<F>);
impl<F: FnMut() + Send + 'static> Clock for Hooked<F> {
    fn monotonic(&self) -> Duration {
        if let Ok(mut hook) = self.0.try_lock() {
            (*hook)();
        }
        Duration::from_secs(1)
    }
    fn wall(&self) -> f64 {
        NOW as f64
    }
}

fn hooked(hook: impl FnMut() + Send + 'static) -> Budget {
    Budget::after(Arc::new(Hooked(Mutex::new(hook))), Duration::from_secs(600))
}

fn budget() -> Budget {
    hooked(|| {})
}

struct Lab {
    _guard: tempfile::TempDir,
    root: PathBuf,
}

impl Lab {
    /// Private directories `live` (the databases), `vault` and `lab` (for targets).
    fn new() -> Self {
        let guard = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = fs::canonicalize(guard.path()).unwrap();
        for name in ["live", "vault", "lab"] {
            files::make_private_dir(&root.join(name)).unwrap();
        }
        let lab = Self { _guard: guard, root };
        databases(&lab.root.join("live"));
        lab
    }

    fn lab(&self) -> PathBuf {
        self.root.join("lab")
    }

    fn target(&self) -> PathBuf {
        self.lab().join("target")
    }

    fn store(&self, bytes: &[u8]) -> PathBuf {
        let path = self.root.join("vault/bundle.tar.gz");
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        files::create_new_private(&path).unwrap().write_all(bytes).unwrap();
        path
    }

    /// What the job wrote.
    fn exported(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        export::export_snapshot(&mut bytes, &self.root.join("live"), &self.lab(), None, &budget()).unwrap();
        bytes
    }

    fn bundle(&self) -> PathBuf {
        self.store(&self.exported())
    }

    fn snapshot(&self) -> PathBuf {
        bundle::receive_bundle(self.exported().as_slice(), &self.root.join("vault"), "snapshot", &budget()).unwrap()
    }

    /// Nothing restored is left, not even an empty directory.
    fn assert_clean(&self, why: &str) {
        assert_eq!(fs::read_dir(self.lab()).unwrap().count(), 0, "{why}: something was left behind");
    }
}

fn db(path: &Path) -> spud_store::Db {
    spud_store::open_rw(&DbPath::new(path).unwrap(), &OpenOptions::python_shared()).unwrap()
}

fn databases(root: &Path) {
    let event = spud_proto::Value::Object(spud_proto::map_of([("event_id", "fixture-one"), ("severity", "high")]));
    let q = db(&root.join("queue.sqlite"));
    q.execute_batch(
        "CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,result TEXT);
         CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT,archived REAL);",
    )
    .unwrap();
    q.execute(
        "INSERT INTO events VALUES('fixture-one',?1,?2,NULL)",
        [spud_proto::canonical::to_string(&event).as_str(), spud_proto::digest::digest_value(&event).as_str()],
    )
    .unwrap();
    let l = db(&root.join("ledger.sqlite"));
    l.execute_batch("CREATE TABLE entries(seq INTEGER PRIMARY KEY,kind TEXT,body TEXT,previous TEXT,hash TEXT);")
        .unwrap();
    let mut previous = Sha256Hex::zero();
    for seq in 1..=3 {
        let body = spud_proto::Value::from(seq);
        let hash = spud_proto::digest::ledger_entry_hash("fixture", &body, &previous);
        l.execute(
            "INSERT INTO entries VALUES(?1,'fixture',?2,?3,?4)",
            rusqlite::params![seq, spud_proto::canonical::to_string(&body), previous.as_str(), hash.as_str()],
        )
        .unwrap();
        previous = hash;
    }
    db(&root.join("archive.sqlite"))
        .execute_batch("CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,record_digest TEXT);")
        .unwrap();
}

/// The bundle an honest job would have written had `member` been `edit`ed before it ran: the
/// manifest and the checksums are right, and only the content is wrong.
fn rewritten(bytes: &[u8], member: &str, edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let limits = wire::StackLimits { input: 1 << 30, output: 1 << 30, input_code: "in", output_code: "out" };
    let mut tar = wire::read_stack(bytes, limits, None).unwrap();
    let mut members = BTreeMap::new();
    while let Some(h) = tar.next_member().unwrap() {
        let mut data = vec![0; h.size as usize];
        let mut at = 0;
        while at < data.len() {
            at += tar.read_data(&mut data[at..]).unwrap();
        }
        members.insert(h.name_str().unwrap().to_owned(), data);
    }
    edit(members.get_mut(member).unwrap());
    members.remove(MANIFEST);
    let mut gz = wire::gzip_writer(Vec::new());
    let mut tar = wire::TarWriter::new(&mut gz);
    let facts: BTreeMap<_, _> = members
        .iter()
        .map(|(n, d)| (n, FileFact { size: d.len() as u64, sha256: spud_proto::digest::sha256_hex(d).to_string() }))
        .collect();
    let manifest = serde_json::json!({"schema_version": 1, "created_at": NOW, "files": facts});
    tar.append_bytes(MANIFEST, manifest.to_string().as_bytes(), &budget()).unwrap();
    for (name, data) in &members {
        tar.append_bytes(name, data, &budget()).unwrap();
    }
    tar.finish().unwrap();
    gz.finish().unwrap()
}

/// As [`rewritten`], with the member changed through SQLite.
fn rewritten_sql(bytes: &[u8], member: &str, sql: &str) -> Vec<u8> {
    rewritten(bytes, member, |data| {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join("member.sqlite");
        files::create_new_private(&path).unwrap().write_all(data).unwrap();
        let conn = db(&path);
        conn.execute_batch(sql).unwrap();
        conn.close().unwrap();
        *data = fs::read(&path).unwrap();
    })
}

fn digest(n: u8) -> Sha256Hex {
    Sha256Hex::from_bytes([n; 32])
}

fn request(archive: Sha256Hex) -> DrillRequest {
    DrillRequest { clock_qualified: true, ..DrillRequest::new(archive) }
}

/// The recorded digest of a file nobody has touched yet.
fn recorded(source: DrillSource<'_>) -> DrillRequest {
    request(archive_digest(source, &budget()).unwrap())
}

fn drill(source: DrillSource<'_>, target: &Path, request: &DrillRequest) -> Result<DrillReport> {
    run_disposable_restore_drill(source, target, request, &budget())
}

/// A successful run an hour ago, checked by something else; custody is not stated.
fn run() -> RecordedRun {
    RecordedRun {
        outcome: Outcome::Passed,
        written_at: Some(NOW - 3600),
        hold: Hold::None,
        independent_verifier: Answer::Yes,
        ..RecordedRun::unknown(digest(1), digest(2))
    }
}

fn judge(point: &RecoveryPoint) -> BackupPosture {
    // Through the document, as another program would read it.
    let evidence = BackupEvidence::parse(point.to_canonical_json().as_bytes()).unwrap();
    assert_eq!(&evidence, point.evidence());
    let ages = MaxAges { backup: 2 * DAY, verification: 14 * DAY, restore: 90 * DAY };
    evaluate(&evidence, ages, EvaluationClock::Qualified(NOW)).unwrap()
}

/// The report says it failed, and neither the point nor the target is called proven.
fn assert_unproven(report: &DrillReport, why: &str) {
    assert!(!report.application_check_passed(), "{why}");
    assert!(report.failure().is_some(), "{why}");
    let posture = judge(&report.to_recovery_point(&run()).unwrap());
    assert_eq!(posture.overall_state(), PostureState::Failed, "{why}");
    let target = &posture.targets()[0];
    assert!(target.points[0].assurance < Assurance::DisposableRestoreProven, "{why}");
    assert_eq!(target.last_restore_proven_recovery_point, None, "{why}");
    assert!(!posture.to_canonical_json().unwrap().contains("\"disposable_restore_proven\""), "{why}");
}

/// Everything about a file or tree that a write would change.
fn fingerprint(path: &Path) -> Vec<(PathBuf, Signature, u32, Vec<u8>)> {
    let meta = fs::symlink_metadata(path).unwrap();
    let bytes = if meta.is_file() { fs::read(path).unwrap() } else { Vec::new() };
    let mut out = vec![(path.to_owned(), files::signature(&meta), meta.mode(), bytes)];
    if meta.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path).unwrap().map(|e| e.unwrap().path()).collect();
        entries.sort();
        out.extend(entries.iter().flat_map(|p| fingerprint(p)));
    }
    out
}

// ------------------------------------------------------------- round trips

#[test]
fn a_real_archive_is_restored_checked_and_proven() {
    let lab = Lab::new();
    let path = lab.bundle();
    let before = fingerprint(&lab.root.join("vault"));
    let sha256 = spud_proto::digest::sha256_hex(&fs::read(&path).unwrap());
    let report = drill(DrillSource::Bundle(&path), &lab.target(), &request(sha256.clone())).unwrap();

    assert!(report.integrity_check_passed() && report.application_check_passed());
    assert_eq!((report.archive(), report.drilled_at(), report.failure()), (&sha256, Some(NOW), None));
    assert_eq!(report.files().keys().collect::<Vec<_>>(), ["archive.sqlite", "ledger.sqlite", "queue.sqlite"]);
    assert_eq!(report.kept(), None);
    assert_eq!(fingerprint(&lab.root.join("vault")), before, "the source was changed");
    lab.assert_clean("after a good drill");

    let point = report.to_recovery_point(&run()).unwrap();
    let posture = judge(&point);
    assert_eq!(posture.overall_state(), PostureState::DisposableRestoreProven);
    let proven = posture.targets()[0].last_restore_proven_recovery_point.clone().unwrap();
    assert_eq!((proven.archive, proven.assurance), (Some(sha256.clone()), Assurance::DisposableRestoreProven));
    // The report is one posture reads back.
    assert_eq!(BackupPosture::parse(posture.to_canonical_json().unwrap().as_bytes()).unwrap(), posture);

    let json: serde_json::Value = serde_json::from_str(point.to_canonical_json()).unwrap();
    assert_eq!(json["schema"], "spudguard.backup-evidence.v1");
    assert_eq!(
        json["targets"][0]["points"][0]["restore"],
        serde_json::json!({"archive": sha256.as_str(), "disposable": "yes", "integrity": "passed",
            "application": "passed", "at": NOW})
    );
}

#[test]
fn a_snapshot_directory_is_drilled_under_its_manifest() {
    let lab = Lab::new();
    let path = lab.snapshot();
    let before = fingerprint(&path);
    let sha256 = spud_proto::digest::sha256_hex(&fs::read(path.join(MANIFEST)).unwrap());
    let report = drill(DrillSource::Snapshot(&path), &lab.target(), &request(sha256)).unwrap();
    assert_eq!(
        judge(&report.to_recovery_point(&run()).unwrap()).overall_state(),
        PostureState::DisposableRestoreProven
    );
    assert_eq!(fingerprint(&path), before, "the source was changed");
    lab.assert_clean("after a good drill");

    // A member changed, then removed, under the honest manifest.
    let request = recorded(DrillSource::Snapshot(&path));
    db(&path.join("queue.sqlite")).execute("UPDATE events SET result='{}'", []).unwrap();
    let report = drill(DrillSource::Snapshot(&path), &lab.target(), &request).unwrap();
    assert_eq!(report.failure(), Some("manifest_file_mismatch"));
    assert_unproven(&report, "changed member");
    fs::remove_file(path.join("queue.sqlite")).unwrap();
    let report = drill(DrillSource::Snapshot(&path), &lab.target(), &request).unwrap();
    assert_eq!(report.failure(), Some("missing_bundle_member"));
    assert_unproven(&report, "missing member");
    lab.assert_clean("after two bad drills");
}

// ------------------------------------------------------- what is not claimed

#[test]
fn custody_is_unknown_until_the_caller_states_it() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let report = drill(source, &lab.target(), &recorded(source)).unwrap();

    let posture = judge(&report.to_recovery_point(&run()).unwrap());
    assert_eq!(posture.overall_state(), PostureState::DisposableRestoreProven);
    assert_eq!(posture.overall_trust_domain(), TrustDomain::Unknown);
    assert!(posture.findings().contains(&Finding::NoIndependentRecoveryPoint));

    let states = |writable, key, custody| {
        let mut run = run();
        run.vault.writable_by_target = writable;
        run.vault.shares_root_key = key;
        run.vault.distinct_custody = custody;
        judge(&report.to_recovery_point(&run).unwrap()).overall_trust_domain()
    };
    assert_eq!(states(Answer::No, Answer::No, Answer::Yes), TrustDomain::IndependentCustody);
    assert_eq!(states(Answer::No, Answer::No, Answer::Unknown), TrustDomain::Unknown);
    assert_eq!(states(Answer::Yes, Answer::No, Answer::Yes), TrustDomain::SameRootKeyDomain);
}

#[test]
fn a_drill_alone_proves_nothing_the_caller_has_not_stated() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let report = drill(source, &lab.target(), &recorded(source)).unwrap();
    let posture = |report: &DrillReport, run: &RecordedRun| judge(&report.to_recovery_point(run).unwrap());

    let silent = posture(&report, &RecordedRun::unknown(digest(1), digest(2)));
    assert_eq!(silent.overall_state(), PostureState::Unknown);
    assert_eq!(silent.targets()[0].points[0].assurance, Assurance::None);

    // Checked by the job itself.
    let own = posture(&report, &RecordedRun { independent_verifier: Answer::No, ..run() });
    assert_eq!(own.targets()[0].points[0].assurance, Assurance::BackupWritten);
    assert_eq!(own.targets()[0].points[0].integrity.reason, Reason::VerifierNotIndependent);

    // Written after it was drilled: about another archive.
    let late = posture(&report, &RecordedRun { written_at: Some(NOW + 1), ..run() });
    assert_eq!(late.targets()[0].points[0].restore.reason, Reason::CheckPrecedesBackup);

    // No qualified clock.
    let request = DrillRequest { clock_qualified: false, ..recorded(source) };
    let undated = drill(source, &lab.target(), &request).unwrap();
    assert_eq!(undated.drilled_at(), None);
    let undated = posture(&undated, &run());
    assert_eq!(
        undated.targets()[0].points[0].restore,
        Check { state: CheckState::Unknown, reason: Reason::TimeUnknown }
    );
    assert_ne!(undated.overall_state(), PostureState::DisposableRestoreProven);
}

// --------------------------------------------------------- damaged archives

#[test]
fn a_changed_byte_is_never_proven() {
    let lab = Lab::new();
    let good = lab.exported();
    let path = lab.store(&good);
    let original = recorded(DrillSource::Bundle(&path));
    let mut steps: Vec<usize> = (10..good.len()).step_by(good.len() / 23).collect();
    steps.extend([good.len() - 8, good.len() - 1]);
    for at in steps {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        let path = lab.store(&bytes);
        let source = DrillSource::Bundle(&path);
        // Judged by the digest the job recorded: refused unopened.
        let report = drill(source, &lab.target(), &original).unwrap();
        assert_eq!(report.failure(), Some("drill_archive_mismatch"), "byte {at}");
        assert_eq!(report.archive(), &original.archive);
        assert_unproven(&report, &format!("byte {at}, recorded digest"));
        // Somebody rewrote the record as well: the archive does not hold together.
        let report = drill(source, &lab.target(), &recorded(source)).unwrap();
        assert!(!report.integrity_check_passed(), "byte {at}");
        assert_unproven(&report, &format!("byte {at}, rewritten digest"));
        lab.assert_clean("changed byte");
    }
    for length in [0, 5, 100, good.len() / 2, good.len() - 4] {
        let path = lab.store(&good[..length]);
        let source = DrillSource::Bundle(&path);
        assert_unproven(&drill(source, &lab.target(), &recorded(source)).unwrap(), &format!("cut at {length}"));
        lab.assert_clean("cut");
    }
}

#[test]
fn an_intact_archive_of_a_bad_database_fails_the_application_check() {
    let lab = Lab::new();
    let good = lab.exported();
    // The rebuilt bundle itself is fine.
    let path = lab.store(&rewritten(&good, "queue.sqlite", |_| {}));
    let source = DrillSource::Bundle(&path);
    assert!(drill(source, &lab.target(), &recorded(source)).unwrap().application_check_passed());

    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("not a database", "sqlite_integrity", rewritten(&good, "queue.sqlite", |d| d[..16].fill(b'x'))),
        ("cut short", "sqlite_integrity", rewritten(&good, "archive.sqlite", |d| d.truncate(50))),
        ("a broken page", "", rewritten(&good, "ledger.sqlite", |d| d[4096..].fill(0xff))),
        (
            "a broken chain",
            "ledger_integrity",
            rewritten_sql(&good, "ledger.sqlite", "DELETE FROM entries WHERE seq=2"),
        ),
        (
            "a changed case",
            "queue_evidence_integrity",
            rewritten_sql(&good, "queue.sqlite", "UPDATE events SET body='{\"event_id\":\"fixture-one\"}'"),
        ),
        (
            "a view for a table",
            "drill_expected_table",
            rewritten_sql(
                &good,
                "queue.sqlite",
                "ALTER TABLE archived_events RENAME TO old; CREATE VIEW archived_events AS SELECT * FROM old",
            ),
        ),
        ("a lost table", "", rewritten_sql(&good, "queue.sqlite", "DROP TABLE archived_events")),
    ];
    for (why, code, bytes) in cases {
        let path = lab.store(&bytes);
        let source = DrillSource::Bundle(&path);
        let report = drill(source, &lab.target(), &recorded(source)).unwrap();
        assert!(report.integrity_check_passed(), "{why}: {:?}", report.failure());
        if !code.is_empty() {
            assert_eq!(report.failure(), Some(code), "{why}");
        }
        assert_unproven(&report, why);
        lab.assert_clean(why);
    }
}

#[test]
fn expected_tables_and_rows_must_be_there() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let expect = |member: &str, table: &str, min_rows| {
        let table = ExpectedTable { member: member.into(), table: table.into(), min_rows };
        drill(source, &lab.target(), &DrillRequest { expected_tables: vec![table], ..recorded(source) })
    };
    assert!(expect("ledger.sqlite", "entries", 3).unwrap().application_check_passed());
    for (member, table, rows, code) in [
        ("ledger.sqlite", "entries", 4, "drill_expected_rows"),
        ("ledger.sqlite", "absent", 0, "drill_expected_table"),
        ("operator.sqlite", "audit", 0, "drill_expected_member"),
    ] {
        let report = expect(member, table, rows).unwrap();
        assert_eq!(report.failure(), Some(code));
        assert_unproven(&report, code);
    }
    for (member, table) in [
        ("ledger.sqlite", "entries\" --"),
        ("ledger.sqlite", ""),
        ("ledger.sqlite", "a.b"),
        ("../x.sqlite", "entries"),
        ("manifest.json", "entries"),
    ] {
        assert_eq!(expect(member, table, 0).unwrap_err().code(), "drill_expectation", "{member} {table}");
    }
    lab.assert_clean("expectations");
}

// ---------------------------------------------------------------- targets

#[test]
fn a_target_that_is_not_fresh_is_refused_untouched() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let request = recorded(source);
    let at = |name: &str| lab.lab().join(name);
    let dir = |name: &str, mode| {
        files::make_private_dir(&at(name)).unwrap();
        fs::set_permissions(at(name), fs::Permissions::from_mode(mode)).unwrap();
    };
    dir("full", 0o700);
    fs::write(at("full/somebody-elses"), b"keep me").unwrap();
    dir("empty", 0o700);
    dir("wide", 0o755);
    dir("readonly", 0o500);
    fs::write(at("file"), b"keep me").unwrap();
    symlink(at("empty"), at("link")).unwrap();
    symlink(at("nowhere"), at("dangling")).unwrap();
    let before = fingerprint(&lab.root);
    for (name, code) in [
        ("full", "drill_target_not_empty"),
        ("link", "drill_target_symlink"),
        ("link/", "drill_target_symlink"),
        ("dangling", "drill_target_symlink"),
        ("link/below", "drill_target_permissions"),
        ("wide", "drill_target_permissions"),
        ("wide/below", "drill_target_permissions"),
        ("readonly", "drill_target_permissions"),
        ("file", "drill_target_permissions"),
        ("empty/..", "drill_target_path"),
        ("empty/../fresh", "drill_target_path"),
    ] {
        assert_eq!(drill(source, &at(name), &request).unwrap_err().code(), code, "{name}");
        assert_eq!(fingerprint(&lab.root), before, "{name}: something was changed");
    }
    assert!(drill(source, &at("no/parent"), &request).unwrap_err().is_not_found());
    assert_eq!(fingerprint(&lab.root), before);
    // The target is judged first: not even an unreadable source is looked at.
    assert_eq!(
        drill(DrillSource::Bundle(&at("absent")), &at("full"), &request).unwrap_err().code(),
        "drill_target_not_empty"
    );
}

#[test]
fn a_target_inside_the_source_is_refused() {
    let lab = Lab::new();
    let path = lab.snapshot();
    let source = DrillSource::Snapshot(&path);
    let before = fingerprint(&lab.root);
    let request = recorded(source);
    assert_eq!(drill(source, &path.join("inside"), &request).unwrap_err().code(), "drill_target_inside_source");
    assert_eq!(drill(source, &path, &request).unwrap_err().code(), "drill_target_not_empty");
    assert_eq!(fingerprint(&lab.root), before);
}

#[test]
fn the_callers_empty_directory_stays_and_stays_empty() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    files::make_private_dir(&lab.target()).unwrap();
    assert!(drill(source, &lab.target(), &recorded(source)).unwrap().application_check_passed());
    assert_eq!(fs::read_dir(lab.target()).unwrap().count(), 0);
}

#[test]
fn restored_files_are_kept_only_on_request() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let request = DrillRequest { teardown: Teardown::KeepForInspection, ..recorded(source) };
    let report = drill(source, &lab.target(), &request).unwrap();
    let kept = lab.target().join(RESTORED);
    assert_eq!(report.kept(), Some(kept.as_path()));
    for dir in [lab.target(), kept.clone()] {
        assert_eq!(fs::symlink_metadata(dir).unwrap().mode() & 0o7777, 0o700);
    }
    for name in report.files().keys().map(String::as_str).chain([MANIFEST]) {
        let meta = fs::symlink_metadata(kept.join(name)).unwrap();
        assert_eq!((meta.mode() & 0o7777, meta.nlink()), (0o600, 1), "{name}");
    }
    verify::snapshot(&kept, false, &budget()).unwrap();
    // The next drill does not mix with it.
    assert_eq!(drill(source, &lab.target(), &request).unwrap_err().code(), "drill_target_not_empty");
}

// ------------------------------------------------------------- no conclusion

#[test]
fn a_source_that_is_not_private_is_not_read() {
    let lab = Lab::new();
    let path = lab.bundle();
    let request = recorded(DrillSource::Bundle(&path));
    let link = lab.root.join("vault/link");
    symlink(&path, &link).unwrap();
    assert_eq!(drill(DrillSource::Bundle(&link), &lab.target(), &request).unwrap_err().code(), "segment_permissions");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(drill(DrillSource::Bundle(&path), &lab.target(), &request).unwrap_err().code(), "segment_permissions");
    fs::remove_file(&path).unwrap();
    assert!(drill(DrillSource::Bundle(&path), &lab.target(), &request).unwrap_err().is_not_found());
    lab.assert_clean("unreadable source");

    let snapshot = lab.snapshot();
    let source = DrillSource::Snapshot(&snapshot);
    let request = recorded(source);
    fs::write(snapshot.join("extra"), b"x").unwrap();
    assert_eq!(drill(source, &lab.target(), &request).unwrap_err().code(), "snapshot_member");
    lab.assert_clean("extra member");
}

#[test]
fn a_source_that_changes_during_the_drill_gives_no_evidence() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let request = recorded(source);
    // Same bytes, written again while the restored files are being checked.
    let (queue, victim) = (lab.target().join(RESTORED).join("queue.sqlite"), path.clone());
    let mut fired = false;
    let budget = hooked(move || {
        if !fired && queue.exists() {
            fired = true;
            let bytes = fs::read(&victim).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            fs::write(&victim, bytes).unwrap();
        }
    });
    let refused = run_disposable_restore_drill(source, &lab.target(), &request, &budget).unwrap_err();
    assert_eq!(refused.code(), "drill_source_changed");
    lab.assert_clean("changed source");
}

#[test]
fn a_deadline_gives_no_evidence_and_leaves_nothing() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let request = recorded(source);
    let expired = Budget::expired(Arc::new(crate::SystemClock));
    assert!(run_disposable_restore_drill(source, &lab.target(), &request, &expired).is_err());
    lab.assert_clean("expired before");

    // Expiring once the restored files are there: neither passed nor failed.
    struct Cliff(PathBuf);
    impl Clock for Cliff {
        fn monotonic(&self) -> Duration {
            Duration::from_secs(if self.0.exists() { 100 } else { 1 })
        }
        fn wall(&self) -> f64 {
            NOW as f64
        }
    }
    let cliff = Arc::new(Cliff(lab.target().join(RESTORED).join("queue.sqlite")));
    let budget = Budget::until(cliff, Duration::from_secs(50));
    assert!(run_disposable_restore_drill(source, &lab.target(), &request, &budget).is_err());
    lab.assert_clean("expired during");
}

#[test]
fn teardown_never_removes_what_the_drill_did_not_make() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let request = recorded(source);
    let (restored, stray) = (lab.target().join(RESTORED), lab.target().join("stray"));
    let made = stray.clone();
    let budget = hooked(move || {
        if restored.exists() && !made.exists() {
            fs::write(&made, b"keep me").unwrap();
        }
    });
    let refused = run_disposable_restore_drill(source, &lab.target(), &request, &budget).unwrap_err();
    assert_eq!(refused.code(), "drill_teardown");
    assert_eq!(fs::read(stray).unwrap(), b"keep me");
    assert!(!lab.target().join(RESTORED).exists());
}

#[test]
fn a_drill_that_loses_the_target_to_another_leaves_the_others_files() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let request = recorded(source);
    files::make_private_dir(&lab.target()).unwrap();
    // The other drill starts in the same empty target while this one still hashes its source.
    let (started, theirs) = (Arc::new(AtomicBool::new(false)), lab.target().join(RESTORED));
    let (started_too, their_file) = (started.clone(), theirs.join("queue.sqlite"));
    let budget = hooked(move || {
        if started_too.load(Ordering::SeqCst) && !theirs.exists() {
            files::make_private_dir(&theirs).unwrap();
            fs::write(theirs.join("queue.sqlite"), b"theirs").unwrap();
        }
    });
    started.store(true, Ordering::SeqCst);
    let refused = run_disposable_restore_drill(source, &lab.target(), &request, &budget).unwrap_err();
    assert_eq!(fs::read(their_file).unwrap(), b"theirs");
    assert_eq!(refused.code(), "drill_target_not_empty");
}

#[test]
fn a_failure_of_the_drills_own_surroundings_is_no_evidence_about_the_archive() {
    let lab = Lab::new();
    let path = lab.bundle();
    let source = DrillSource::Bundle(&path);
    let request = recorded(source);
    // Something in this process holds a restored file, so SQLite is not allowed to open it.
    let restored = lab.target().join(RESTORED).join("queue.sqlite");
    let mut held = None;
    let budget = hooked(move || {
        if held.is_none() && restored.exists() {
            held = spud_store::fs::open_regular_reader(&restored).ok();
        }
    });
    let found = run_disposable_restore_drill(source, &lab.target(), &request, &budget);
    assert_eq!(found.unwrap_err().code(), "raw_file_in_use");
    lab.assert_clean("no conclusion");

    use rusqlite::ffi;
    let concluded = |code| {
        let e = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
        conclude::<()>(Err(BackupError::from(e)), &self::budget())
    };
    for code in [ffi::SQLITE_IOERR, ffi::SQLITE_NOMEM, ffi::SQLITE_FULL, ffi::SQLITE_CANTOPEN, ffi::SQLITE_BUSY] {
        assert!(concluded(code).is_err(), "SQLite code {code} was taken for a bad archive");
    }
    for code in [ffi::SQLITE_CORRUPT, ffi::SQLITE_NOTADB, ffi::SQLITE_ERROR, ffi::SQLITE_TOOBIG] {
        assert!(matches!(concluded(code), Ok(Err(_))), "SQLite code {code} was not taken for a bad archive");
    }
}

#[test]
fn a_trigger_in_an_archive_fails_the_application_check() {
    let lab = Lab::new();
    let sql = "CREATE TRIGGER hidden AFTER INSERT ON events BEGIN DELETE FROM events; END";
    let path = lab.store(&rewritten_sql(&lab.exported(), "queue.sqlite", sql));
    let source = DrillSource::Bundle(&path);
    let report = drill(source, &lab.target(), &recorded(source)).unwrap();
    assert_eq!(report.failure(), Some("snapshot_schema_surface"));
    assert_unproven(&report, "a trigger");
    lab.assert_clean("a trigger");
}

#[test]
fn a_replaced_empty_target_is_not_used() {
    let lab = Lab::new();
    files::make_private_dir(&lab.target()).unwrap();
    let checked = Target::check(&lab.target()).unwrap();
    fs::rename(lab.target(), lab.lab().join("original")).unwrap();
    files::make_private_dir(&lab.target()).unwrap();
    assert_eq!(Disposable::create(checked).unwrap_err().code(), "drill_target_changed");
    assert_eq!(fs::read_dir(lab.target()).unwrap().count(), 0);
}

#[test]
fn a_replaced_stage_is_neither_removed_nor_reported_as_checked() {
    for keep in [false, true] {
        let lab = Lab::new();
        let disposable = Disposable::create(Target::check(&lab.target()).unwrap()).unwrap();
        let stage = disposable.stage.clone();
        fs::rename(&stage, lab.lab().join("original")).unwrap();
        files::make_private_dir(&stage).unwrap();
        fs::write(stage.join("other"), b"preserve").unwrap();
        let result = if keep { disposable.keep().map(drop) } else { disposable.dispose() };
        assert_eq!(result.unwrap_err().code(), "drill_target_changed");
        assert_eq!(fs::read(stage.join("other")).unwrap(), b"preserve");
    }
}

#[test]
fn a_quick_check_cannot_certify_an_earlier_manifest() {
    use crate::confidence::verify_latest_bundle_readonly;
    let lab = Lab::new();
    let snap = lab.snapshot();
    let vault = snap.parent().unwrap();
    let manifest = snap.join(MANIFEST);
    // Replace the manifest after its single bounded read and before the database
    // checks. The contents remain valid, so a digest or SQL check alone passes.
    let mut checks = 0;
    let budget = hooked(move || {
        checks += 1;
        if checks == 10 {
            let copy = fs::read(&manifest).unwrap();
            spud_store::fs::write_private_file_atomic(&manifest, &copy).unwrap();
        }
    });
    let receipt = verify_latest_bundle_readonly(vault, &budget).unwrap();
    assert_eq!(receipt.checked_items, 4);
    assert!(!receipt.verified_ok);
    assert_eq!(receipt.failure_code, Some("snapshot_file_changed"));
    assert!(verify_latest_bundle_readonly(vault, &self::budget()).unwrap().verified_ok);
}
