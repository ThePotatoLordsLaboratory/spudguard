//! Real evidence files in temporary directories, some of them from real restore drills.

use super::*;
use crate::budget::{Budget, Clock};
use crate::export;
use crate::posture::{
    Answer, Assurance, CheckState, Finding, Hold, Outcome, PointEvidence, PostureState, RestoreEvidence, TrustDomain,
    VaultEvidence, VerificationEvidence,
};
use crate::restore_drill::{DrillRequest, DrillSource, RecordedRun, archive_digest, run_disposable_restore_drill};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::Arc;
use std::time::Duration;

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const AGES: MaxAges = MaxAges { backup: 2 * DAY, verification: 14 * DAY, restore: 90 * DAY };
const CLOCK: EvaluationClock = EvaluationClock::Qualified(NOW);

// ---------------------------------------------------------------- fixtures

/// The private directories `evidence` and `out`.
struct Lab {
    _guard: tempfile::TempDir,
    root: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let guard = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = fs::canonicalize(guard.path()).unwrap();
        let lab = Self { _guard: guard, root };
        lab.dir("evidence");
        lab.dir("out");
        lab
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.root.join(name);
        files::make_private_dir(&path).unwrap();
        path
    }

    fn evidence(&self) -> PathBuf {
        self.root.join("evidence")
    }

    fn output(&self) -> PathBuf {
        self.root.join("out/posture.json")
    }

    /// A new evidence file.
    fn put(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.evidence().join(name);
        files::create_new_private(&path).unwrap().write_all(bytes).unwrap();
        path
    }

    fn refresh(&self) -> Result<BackupPosture> {
        refresh_posture_snapshot(EvidenceSource::Directory(&self.evidence()), &self.output(), AGES, CLOCK)
    }

    /// The snapshot as a reader finds it; there is nothing else in its directory.
    fn snapshot(&self) -> BackupPosture {
        let names = files::list_names(&self.root.join("out"), 8, "too_many").unwrap();
        assert_eq!(names.into_iter().collect::<Vec<_>>(), ["posture.json"]);
        let meta = fs::symlink_metadata(self.output()).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        BackupPosture::parse(&fs::read(self.output()).unwrap()).unwrap()
    }

    /// Everything a write to the snapshot would change.
    fn fingerprint(&self) -> (files::Signature, Vec<u8>) {
        let meta = fs::symlink_metadata(self.output()).unwrap();
        (files::signature(&meta), fs::read(self.output()).unwrap())
    }

    /// The refresh is refused, and the snapshot there was is the snapshot there is.
    fn assert_refused(&self, code: &str, why: &str) {
        let before = self.fingerprint();
        assert_eq!(self.refresh().unwrap_err().code(), code, "{why}");
        assert_eq!(self.fingerprint(), before, "{why}");
        self.snapshot();
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn digest(n: u8) -> Sha256Hex {
    Sha256Hex::from_bytes([n; 32])
}

fn vault(n: u8, writable: Answer, shares_key: Answer, distinct: Answer) -> VaultEvidence {
    VaultEvidence {
        vault: digest(n),
        writable_by_target: writable,
        shares_root_key: shares_key,
        distinct_custody: distinct,
    }
}

fn unknown_vault(n: u8) -> VaultEvidence {
    vault(n, Answer::Unknown, Answer::Unknown, Answer::Unknown)
}

/// A restore-proven archive in vault 2, written `age` seconds ago.
fn point(archive: u8, age: i64) -> PointEvidence {
    PointEvidence {
        vault: digest(2),
        archive: Some(digest(archive)),
        outcome: Outcome::Passed,
        written_at: Some(NOW - age),
        hold: Hold::None,
        verification: Some(VerificationEvidence {
            archive: digest(archive),
            independent: Answer::Yes,
            outcome: Outcome::Passed,
            at: Some(NOW - age + 1),
        }),
        restore: Some(RestoreEvidence {
            archive: digest(archive),
            disposable: Answer::Yes,
            integrity: Outcome::Passed,
            application: Outcome::Passed,
            at: Some(NOW - age + 1),
        }),
    }
}

fn evidence(target: u8, vault: VaultEvidence, points: Vec<PointEvidence>) -> Vec<u8> {
    let target = TargetEvidence { target: digest(target), vaults: vec![vault], points };
    canonical(&BackupEvidence { schema: EVIDENCE_SCHEMA.to_owned(), targets: vec![target] })
}

fn canonical(evidence: &BackupEvidence) -> Vec<u8> {
    spud_proto::canonical(evidence).unwrap().into_bytes()
}

/// Target 1, a proven archive an hour old, custody not stated.
fn good() -> Vec<u8> {
    evidence(1, unknown_vault(2), vec![point(9, 3600)])
}

// ------------------------------------------------------------ real archives

struct Fixed;
impl Clock for Fixed {
    fn monotonic(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn wall(&self) -> f64 {
        NOW as f64
    }
}

fn budget() -> Budget {
    Budget::after(Arc::new(Fixed), Duration::from_secs(600))
}

/// An archive as a job would export it, of empty databases.
fn exported(lab: &Lab) -> Vec<u8> {
    let live = lab.dir("live");
    for (name, sql) in [
        (
            "queue.sqlite",
            "CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,result TEXT);
             CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT,archived REAL);",
        ),
        ("ledger.sqlite", "CREATE TABLE entries(seq INTEGER PRIMARY KEY,kind TEXT,body TEXT,previous TEXT,hash TEXT);"),
        ("archive.sqlite", "CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT,body_digest TEXT,record_digest TEXT);"),
    ] {
        let path = spud_store::DbPath::new(live.join(name)).unwrap();
        let db = spud_store::open_rw(&path, &spud_store::OpenOptions::python_shared()).unwrap();
        db.execute_batch(sql).unwrap();
        db.close().unwrap();
    }
    let mut bytes = Vec::new();
    export::export_snapshot(&mut bytes, &live, &lab.dir("stage"), None, &budget()).unwrap();
    bytes
}

/// Store `bytes` as an archive, drill it, and write the evidence down.
fn drill(lab: &Lab, bytes: &[u8], run: &RecordedRun) -> &'static str {
    let archive = lab.dir("vault").join("bundle.tar.gz");
    files::create_new_private(&archive).unwrap().write_all(bytes).unwrap();
    let source = DrillSource::Bundle(&archive);
    let request =
        DrillRequest { clock_qualified: true, ..DrillRequest::new(archive_digest(source, &budget()).unwrap()) };
    let report = run_disposable_restore_drill(source, &lab.dir("drills").join("target"), &request, &budget()).unwrap();
    lab.put("drill.json", report.to_recovery_point(run).unwrap().to_canonical_json().as_bytes());
    report.failure().unwrap_or("passed")
}

/// A run an hour ago, checked by something else.
fn recorded(vault: VaultEvidence) -> RecordedRun {
    RecordedRun {
        vault,
        outcome: Outcome::Passed,
        written_at: Some(NOW - 3600),
        hold: Hold::None,
        independent_verifier: Answer::Yes,
        ..RecordedRun::unknown(digest(1), digest(2))
    }
}

#[test]
fn a_real_drill_becomes_the_snapshot_and_custody_is_what_was_stated() {
    let same_root = [Finding::NotIndependentTrustDomain, Finding::NoIndependentRecoveryPoint];
    for (custody, domain, findings) in [
        (
            unknown_vault(2),
            TrustDomain::Unknown,
            &[Finding::TrustDomainUnknown, Finding::NoIndependentRecoveryPoint][..],
        ),
        (vault(2, Answer::Yes, Answer::No, Answer::Yes), TrustDomain::SameRootKeyDomain, &same_root[..]),
        (vault(2, Answer::No, Answer::Yes, Answer::Yes), TrustDomain::SameRootKeyDomain, &same_root[..]),
        (vault(2, Answer::No, Answer::No, Answer::Unknown), TrustDomain::Unknown, &[][..]),
        (vault(2, Answer::No, Answer::No, Answer::Yes), TrustDomain::IndependentCustody, &[][..]),
    ] {
        let lab = Lab::new();
        let bytes = exported(&lab);
        assert_eq!(drill(&lab, &bytes, &recorded(custody)), "passed");
        let returned = lab.refresh().unwrap();
        let written = lab.snapshot();
        assert_eq!(written, returned);
        assert_eq!(fs::read_to_string(lab.output()).unwrap(), returned.to_canonical_json().unwrap());

        assert!(written.clock_qualified());
        assert_eq!(written.overall_state(), PostureState::DisposableRestoreProven);
        assert_eq!(written.overall_trust_domain(), domain);
        let target = &written.targets()[0];
        assert_eq!(target.target, digest(1));
        assert_eq!(target.points.len(), 1);
        let p = &target.points[0];
        assert_eq!((p.assurance, p.trust_domain), (Assurance::DisposableRestoreProven, domain));
        for check in [p.written, p.integrity, p.restore] {
            assert_eq!(check.state, CheckState::Current);
        }
        assert!(findings.iter().all(|f| target.findings.contains(f)), "{:?}", target.findings);
        assert_eq!(target.last_independent_recovery_point.is_some(), domain == TrustDomain::IndependentCustody);
    }
}

#[test]
fn a_failed_drill_is_recorded_as_failed() {
    let lab = Lab::new();
    let mut bytes = exported(&lab);
    bytes.truncate(bytes.len() / 2);
    let custody = vault(2, Answer::No, Answer::No, Answer::Yes);
    assert_ne!(drill(&lab, &bytes, &recorded(custody)), "passed");
    lab.refresh().unwrap();

    let written = lab.snapshot();
    assert_eq!(written.overall_state(), PostureState::Failed);
    assert_ne!(written.overall_trust_domain(), TrustDomain::IndependentCustody, "no good point lies in that vault");
    let target = &written.targets()[0];
    assert_eq!(target.points[0].assurance, Assurance::BackupWritten);
    assert_eq!(target.points[0].integrity.state, CheckState::Failed);
    assert_eq!(target.last_verified_recovery_point, None);
    for f in [Finding::FailedPointRecorded, Finding::NoVerifiedRecoveryPoint, Finding::NoRestoreProvenRecoveryPoint] {
        assert!(written.findings().contains(&f), "{f:?}");
    }
    assert!(!fs::read_to_string(lab.output()).unwrap().contains("\"disposable_restore_proven\""));
}

// ------------------------------------------------------------------ merging

#[test]
fn a_newer_failure_in_another_file_is_the_headline_and_the_earlier_proof_stays() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    assert_eq!(lab.refresh().unwrap().overall_state(), PostureState::DisposableRestoreProven);

    let mut failed = point(8, 60);
    failed.verification.as_mut().unwrap().outcome = Outcome::Failed;
    failed.restore = None;
    lab.put("b.json", &evidence(1, unknown_vault(2), vec![failed]));
    lab.refresh().unwrap();
    let written = lab.snapshot();
    assert_eq!(written.overall_state(), PostureState::Failed);
    let target = &written.targets()[0];
    assert_eq!((written.targets().len(), target.vaults.len(), target.points.len()), (1, 1, 2));
    assert!(target.findings.contains(&Finding::LatestUnverifiedPriorPointPreserved));
    assert_eq!(target.latest.as_ref().unwrap().archive, Some(digest(8)));
    assert_eq!(target.last_restore_proven_recovery_point.as_ref().unwrap().archive, Some(digest(9)));
}

#[test]
fn the_worst_target_is_the_overall_answer() {
    let lab = Lab::new();
    lab.put("a.json", &evidence(1, vault(2, Answer::No, Answer::No, Answer::Yes), vec![point(9, 3600)]));
    lab.put("b.json", &evidence(3, vault(2, Answer::Yes, Answer::No, Answer::Yes), vec![]));
    lab.refresh().unwrap();
    let written = lab.snapshot();
    assert_eq!(written.targets().iter().map(|t| t.target.clone()).collect::<Vec<_>>(), [digest(1), digest(3)]);
    assert_eq!(written.overall_state(), PostureState::Missing);
    assert_eq!(written.overall_trust_domain(), TrustDomain::SameRootKeyDomain);
}

#[test]
fn files_that_contradict_each_other_are_refused() {
    let lab = Lab::new();
    lab.put("a.json", &evidence(1, vault(2, Answer::No, Answer::No, Answer::Unknown), vec![point(9, 3600)]));
    lab.refresh().unwrap();

    // Two half-answers that together would make an independent vault.
    let half = lab.put("b.json", &evidence(1, vault(2, Answer::Unknown, Answer::Unknown, Answer::Yes), vec![]));
    lab.assert_refused("posture_custody_conflict", "custody");
    fs::remove_file(half).unwrap();

    // The same recovery point twice, once as a failure.
    let mut failed = point(9, 3600);
    failed.restore.as_mut().unwrap().integrity = Outcome::Failed;
    lab.put("b.json", &evidence(1, vault(2, Answer::No, Answer::No, Answer::Unknown), vec![failed]));
    lab.assert_refused("posture_duplicate_point", "point");
}

#[test]
fn the_limits_of_the_evaluation_hold_across_files() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    lab.refresh().unwrap();
    for n in 0..=posture::MAX_POINTS {
        lab.put(&format!("p{n}.json"), &evidence(1, unknown_vault(2), vec![point(100 + n as u8, 7200)]));
    }
    lab.assert_refused("posture_point_limit", "points");
}

#[test]
fn the_same_evidence_gives_the_same_bytes() {
    let parts = [
        evidence(1, unknown_vault(2), vec![point(9, 3600)]),
        evidence(1, unknown_vault(2), vec![point(8, 3600)]),
        evidence(1, unknown_vault(2), vec![point(7, 60)]),
        evidence(3, unknown_vault(2), vec![point(9, 3600)]),
        evidence(4, unknown_vault(5), vec![]),
    ];
    let mut outputs = Vec::new();
    // Other creation orders, and other names for the same content.
    for order in [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0], [2, 4, 0, 3, 1]] {
        let lab = Lab::new();
        let mut paths = Vec::new();
        for (at, part) in order.into_iter().enumerate() {
            paths.push(lab.put(&format!("e{at}.json"), &parts[part]));
        }
        lab.refresh().unwrap();
        outputs.push(fs::read(lab.output()).unwrap());
        lab.refresh().unwrap();
        outputs.push(fs::read(lab.output()).unwrap());
        paths.reverse();
        refresh_posture_snapshot(EvidenceSource::Files(&paths), &lab.output(), AGES, CLOCK).unwrap();
        outputs.push(fs::read(lab.output()).unwrap());
    }
    assert!(outputs.iter().all(|o| *o == outputs[0]));
}

#[test]
fn time_comes_from_the_caller() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    let dir = lab.evidence();
    let at = |clock| collect_and_evaluate_posture(EvidenceSource::Directory(&dir), AGES, clock).unwrap();
    assert_eq!(at(CLOCK).overall_state(), PostureState::DisposableRestoreProven);
    assert_eq!(at(EvaluationClock::Qualified(NOW + 3 * DAY)).overall_state(), PostureState::Stale);
    let unqualified = at(EvaluationClock::Unqualified);
    assert_eq!((unqualified.overall_state(), unqualified.clock_qualified()), (PostureState::Unknown, false));
    let ages = MaxAges { backup: 0, ..AGES };
    let refused = collect_and_evaluate_posture(EvidenceSource::Directory(&dir), ages, CLOCK);
    assert_eq!(refused.unwrap_err().code(), "posture_max_age");
}

// ------------------------------------------------------------- bad evidence

#[test]
fn one_bad_file_beside_a_good_one_stops_everything() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    lab.refresh().unwrap();

    let other = evidence(3, unknown_vault(2), vec![point(9, 3600)]);
    let spaced = [b" ".as_slice(), &other].concat();
    let newline = [&other, b"\n".as_slice()].concat();
    let reordered = String::from_utf8(other.clone()).unwrap().replacen('{', "{\"targets\":[],", 1).into_bytes();
    let versioned = String::from_utf8(other.clone()).unwrap().replace("evidence.v1", "evidence.v2").into_bytes();
    let huge = vec![b' '; MAX_EVIDENCE_BYTES + 1];
    let none = canonical(&BackupEvidence { schema: EVIDENCE_SCHEMA.to_owned(), targets: vec![] });
    let report = fs::read(lab.output()).unwrap();
    for (why, bytes, code) in [
        ("space", &spaced, "posture_evidence_not_canonical"),
        ("newline", &newline, "posture_evidence_not_canonical"),
        ("another schema", &versioned, "backup_evidence_schema"),
        ("too large", &huge, "file_too_large"),
        ("no target", &none, "posture_evidence_empty"),
    ] {
        let path = lab.put("b.json", bytes);
        lab.assert_refused(code, why);
        fs::remove_file(path).unwrap();
    }
    for (why, bytes) in [
        ("cut short", &other[..other.len() - 1]),
        ("nothing", b""),
        ("not JSON", b"backup_manifest_invalid"),
        ("a member twice", &reordered),
        ("a report", &report),
    ] {
        let path = lab.put("b.json", bytes);
        let before = lab.fingerprint();
        assert!(lab.refresh().unwrap_err().rejection().is_some(), "{why}");
        assert_eq!(lab.fingerprint(), before, "{why}");
        fs::remove_file(path).unwrap();
    }

    let path = lab.put("b.json", &other);
    for mode in [0o644, 0o640, 0o604, 0o620, 0o601, 0o200, 0o000] {
        chmod(&path, mode);
        lab.assert_refused("file_permissions", &format!("{mode:o}"));
    }
    chmod(&path, 0o400);
    assert_eq!(lab.refresh().unwrap().targets().len(), 2);
}

#[test]
fn only_plain_evidence_files_belong_in_the_directory() {
    let lab = Lab::new();
    let a = lab.put("a.json", &good());
    lab.refresh().unwrap();
    let other = lab.dir("other").join("b.json");
    files::create_new_private(&other).unwrap().write_all(&evidence(3, unknown_vault(2), vec![])).unwrap();

    let b = lab.evidence().join("b.json");
    symlink(&other, &b).unwrap();
    lab.assert_refused("symbolic_path_refused", "a symlink to good evidence");
    fs::remove_file(&b).unwrap();
    symlink(lab.root.join("absent"), &b).unwrap();
    lab.assert_refused("symbolic_path_refused", "a dangling symlink");
    fs::remove_file(&b).unwrap();
    fs::hard_link(&other, &b).unwrap();
    lab.assert_refused("file_hard_linked", "a second name of another file");
    fs::remove_file(&b).unwrap();
    files::make_private_dir(&b).unwrap();
    lab.assert_refused("not_regular_file", "a directory");
    fs::remove_dir(&b).unwrap();
    nix::unistd::mkfifo(&b, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
    lab.assert_refused("not_regular_file", "a pipe");
    fs::remove_file(&b).unwrap();
    for name in ["notes.txt", "b.json.tmp", "b", ".json", "b.JSON"] {
        let path = lab.put(name, &good());
        lab.assert_refused("posture_evidence_name", name);
        fs::remove_file(path).unwrap();
    }
    lab.refresh().unwrap();
    fs::remove_file(a).unwrap();
    lab.assert_refused("posture_evidence_missing", "no evidence is not good evidence");
}

#[test]
fn the_number_of_files_is_bounded() {
    let lab = Lab::new();
    let paths: Vec<_> = (0..MAX_EVIDENCE_FILES)
        .map(|n| lab.put(&format!("{n:03}.json"), &evidence(1, unknown_vault(2), vec![])))
        .collect();
    lab.refresh().unwrap();
    lab.put("more.json", &evidence(1, unknown_vault(2), vec![]));
    lab.assert_refused("posture_evidence_limit", "directory");
    let too_many = [paths, vec![lab.evidence().join("more.json")]].concat();
    let refused = collect_evidence(EvidenceSource::Files(&too_many));
    assert_eq!(refused.unwrap_err().code(), "posture_evidence_limit");
}

#[test]
fn named_files_must_all_be_there_and_be_ours() {
    let lab = Lab::new();
    let a = lab.put("a.json", &good());
    let collect = |paths: &[PathBuf]| collect_evidence(EvidenceSource::Files(paths)).map_err(|e| e.code());
    assert_eq!(collect(&[]), Err("posture_evidence_missing"));
    assert_eq!(collect(&[a.clone(), lab.evidence().join("absent.json")]), Err("posture_evidence_missing"));
    assert_eq!(collect(&[a.clone(), lab.root.join("absent/b.json")]), Err("posture_directory"));
    assert_eq!(collect(&[PathBuf::from("a.json")]), Err("posture_path"));
    assert_eq!(collect(&[lab.root.join("out/../evidence/a.json")]), Err("posture_path"));
    assert_eq!(collect(&[a.clone(), a.clone()]).map(|e| e.targets[0].points.len()), Ok(2));
    let twice = collect_and_evaluate_posture(EvidenceSource::Files(&[a.clone(), a.clone()]), AGES, CLOCK);
    assert_eq!(twice.unwrap_err().code(), "posture_duplicate_point");
    chmod(&lab.evidence(), 0o750);
    assert_eq!(collect(&[a]), Err("posture_directory"));
}

// ------------------------------------------------------------- directories

#[test]
fn unsafe_evidence_directories_are_refused() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    lab.refresh().unwrap();
    let dir = lab.evidence();
    for mode in [0o755, 0o710, 0o701, 0o750] {
        chmod(&dir, mode);
        lab.assert_refused("posture_directory", &format!("{mode:o}"));
    }
    chmod(&dir, 0o700);

    let link = lab.root.join("link");
    symlink(&dir, &link).unwrap();
    let up = lab.root.join("up");
    symlink(&lab.root, &up).unwrap();
    let file = lab.dir("plain").join("file");
    files::create_new_private(&file).unwrap();
    for (path, code) in [
        (link.clone(), "posture_directory"),
        (PathBuf::from(format!("{}/", link.display())), "posture_directory"),
        (up.join("evidence"), "posture_directory"),
        (file, "posture_directory"),
        (lab.root.join("absent"), "posture_directory"),
        (lab.root.join("out/../evidence"), "posture_path"),
        (PathBuf::from("evidence"), "posture_path"),
        (PathBuf::new(), "posture_path"),
    ] {
        let refused = collect_evidence(EvidenceSource::Directory(&path));
        assert_eq!(refused.unwrap_err().code(), code, "{}", path.display());
    }
}

// ----------------------------------------------------------------- snapshot

#[test]
fn unsafe_destinations_are_refused_and_untouched() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    let posture = collect_and_evaluate_posture(EvidenceSource::Directory(&lab.evidence()), AGES, CLOCK).unwrap();
    let write = |path: &Path| write_posture_snapshot_atomic(path, &posture).map_err(|e| e.code());
    let out = lab.root.join("out");

    let link = lab.root.join("link");
    symlink(&out, &link).unwrap();
    let up = lab.root.join("up");
    symlink(&lab.root, &up).unwrap();
    for (path, code) in [
        (PathBuf::from("posture.json"), "posture_path"),
        (PathBuf::new(), "posture_path"),
        (PathBuf::from("/"), "posture_path"),
        (lab.root.join("evidence/../out/posture.json"), "posture_path"),
        (out.join(".."), "posture_path"),
        (link.join("posture.json"), "posture_directory"),
        (up.join("out/posture.json"), "posture_directory"),
        (lab.root.join("absent/posture.json"), "posture_directory"),
    ] {
        assert_eq!(write(&path), Err(code), "{}", path.display());
    }
    for mode in [0o755, 0o770, 0o701] {
        chmod(&out, mode);
        assert_eq!(write(&lab.output()), Err("posture_directory"), "{mode:o}");
    }
    chmod(&out, 0o700);
    assert!(files::list_names(&out, 0, "left_behind").is_ok(), "nothing was written");

    let elsewhere = lab.dir("elsewhere").join("file");
    files::create_new_private(&elsewhere).unwrap().write_all(b"keep").unwrap();
    symlink(&elsewhere, lab.output()).unwrap();
    assert_eq!(write(&lab.output()), Err("symbolic_path_refused"));
    assert_eq!(write(&out.join("posture.json/")), Err("symbolic_path_refused"));
    assert!(fs::symlink_metadata(lab.output()).unwrap().is_symlink());
    fs::remove_file(lab.output()).unwrap();
    symlink(lab.root.join("absent"), lab.output()).unwrap();
    assert_eq!(write(&lab.output()), Err("symbolic_path_refused"));
    assert!(!lab.root.join("absent").exists());
    fs::remove_file(lab.output()).unwrap();
    fs::hard_link(&elsewhere, lab.output()).unwrap();
    assert_eq!(write(&lab.output()), Err("file_hard_linked"));
    fs::remove_file(lab.output()).unwrap();
    assert_eq!(fs::read(&elsewhere).unwrap(), b"keep");
    files::make_private_dir(&lab.output()).unwrap();
    assert_eq!(write(&lab.output()), Err("not_regular_file"));
    fs::remove_dir(lab.output()).unwrap();
    files::create_new_private(&lab.output()).unwrap().write_all(b"public").unwrap();
    chmod(&lab.output(), 0o644);
    assert_eq!(write(&lab.output()), Err("file_permissions"));
    assert_eq!(fs::read(lab.output()).unwrap(), b"public");

    assert!(files::list_names(&out, 1, "left_behind").is_ok(), "a temporary file was left behind");
}

#[test]
fn a_snapshot_is_replaced_whole_and_nothing_is_left_behind() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    lab.refresh().unwrap();
    let first = fs::File::open(lab.output()).unwrap();
    let (before, old) = lab.fingerprint();
    for n in 1..4 {
        let clock = EvaluationClock::Qualified(NOW + n);
        let source = lab.evidence();
        let returned =
            refresh_posture_snapshot(EvidenceSource::Directory(&source), &lab.output(), AGES, clock).unwrap();
        assert_eq!(lab.snapshot(), returned);
    }
    assert_ne!(lab.fingerprint().0.1, before.1, "another file, not the old one rewritten");
    // Whoever had the old one open still reads all of the old one.
    assert_eq!(std::io::read_to_string(first).unwrap().into_bytes(), old);
}

#[test]
fn what_a_reader_would_refuse_never_replaces_a_good_snapshot() {
    let lab = Lab::new();
    lab.put("a.json", &good());
    let json = lab.refresh().unwrap().to_canonical_json().unwrap();
    let before = lab.fingerprint();
    let code = |bytes: &[u8]| publish(&lab.output(), bytes).unwrap_err().code();
    assert_eq!(code(&vec![b' '; MAX_POSTURE_BYTES + 1]), "posture_snapshot_limit");
    assert_eq!(code(format!("{json} ").as_bytes()), "posture_not_canonical");
    // Better than its own facts.
    let inflated =
        json.replace("\"overall_trust_domain\":\"unknown\"", "\"overall_trust_domain\":\"independent_custody\"");
    assert_ne!(inflated, json);
    assert_eq!(code(inflated.as_bytes()), "posture_contradiction");
    assert!(publish(&lab.output(), &json.as_bytes()[..json.len() / 2]).is_err());
    assert!(publish(&lab.output(), b"").is_err());
    assert_eq!(lab.fingerprint(), before);
    lab.snapshot();
    publish(&lab.output(), json.as_bytes()).unwrap();
}

#[test]
fn the_snapshot_never_lies_among_the_evidence() {
    let lab = Lab::new();
    let a = lab.put("a.json", &good());
    let dir = lab.evidence();
    let onto = |source, output: &Path| refresh_posture_snapshot(source, output, AGES, CLOCK).map_err(|e| e.code());
    let refused = Err("posture_output_is_evidence");
    assert_eq!(onto(EvidenceSource::Directory(&dir), &a), refused);
    assert_eq!(onto(EvidenceSource::Directory(&dir), &dir.join("posture.json")), refused);
    assert_eq!(onto(EvidenceSource::Files(std::slice::from_ref(&a)), &a), refused);
    let slashed = [PathBuf::from(format!("{}//a.json", dir.display()))];
    assert_eq!(onto(EvidenceSource::Files(&slashed), &a), refused);
    assert_eq!(fs::read(&a).unwrap(), good());
    assert!(onto(EvidenceSource::Files(std::slice::from_ref(&a)), &dir.join("posture.json")).is_ok());
}
