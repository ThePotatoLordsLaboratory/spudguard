//! Tests of the readiness snapshot file.

use super::super::tests::{at, proposal, ready, run, run_at};
use super::super::{ClockReading, ProposalRef};
use super::file::{Fault, Place, Temp, is_closed, is_private};
use super::*;
use crate::preflight::tests::{ACTING, NEVER, NOW, dependent};
use crate::preflight::{MAX_DEPENDENTS, MAX_ID_LEN, Observation, ServiceRole};
use spud_proto::types::Protection;
use spud_proto::{Rejected, Value};
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

fn allow() -> ReadinessReport {
    run(&proposal(), &ready(ActionClass::IsolateGuest))
}

fn held() -> ReadinessReport {
    let mut req = ready(ActionClass::IsolateGuest);
    req.management.console.health = Observation::unknown();
    run(&proposal(), &req)
}

/// Every dependent refused twice over: the longest list, cut.
fn largest() -> ReadinessReport {
    let mut req = ready(ActionClass::IsolateGuest);
    req.protected.inventory.dependents = (0..MAX_DEPENDENTS)
        .map(|n| dependent(&format!("{n:0>MAX_ID_LEN$}"), ServiceRole::Hypervisor, Protection::Protected))
        .collect();
    run(&proposal(), &req)
}

fn sample() -> ReadinessReport {
    allow()
}

fn canonical() -> Vec<u8> {
    sample().canonical_bytes().unwrap()
}

/// A `0700` folder, by its real path.
struct Folder {
    _guard: tempfile::TempDir,
    path: PathBuf,
}

impl Folder {
    fn new() -> Self {
        let guard = tempfile::Builder::new().permissions(Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = guard.path().canonicalize().unwrap();
        Folder { _guard: guard, path }
    }
    fn file(&self) -> PathBuf {
        self.path.join("snapshot.json")
    }
    /// A folder inside, with this mode.
    fn inner(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.path.join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
    fn names(&self) -> Vec<String> {
        names(&self.path)
    }
}

fn names(folder: &Path) -> Vec<String> {
    let mut all: Vec<_> =
        fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    all.sort();
    all
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Put these bytes there as an owner would: `0600`.
fn plant(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn write(path: &Path) -> Result<usize, &'static str> {
    write_readiness_snapshot_atomic(path, &sample()).map_err(|e| e.code())
}

fn read(path: &Path) -> Result<ReadinessSnapshot, &'static str> {
    read_readiness_snapshot_bounded(path).map_err(|e| e.code())
}

// ---- Where a snapshot may be ----

#[test]
fn only_a_plain_absolute_path_is_accepted() {
    let f = Folder::new();
    f.inner("inner", 0o700);
    let base = f.path.to_str().unwrap();
    for path in [
        "snapshot.json".to_owned(),
        "./snapshot.json".into(),
        "../snapshot.json".into(),
        String::new(),
        "/".into(),
        format!("{base}/inner/../snapshot.json"),
        format!("{base}/inner/.."),
        format!("{base}/./snapshot.json"),
        format!("{base}//snapshot.json"),
        format!("{base}/snapshot.json/"),
    ] {
        assert_eq!(write(Path::new(&path)), Err("readiness_snapshot_path"), "{path:?}");
        assert_eq!(read(Path::new(&path)).unwrap_err(), "readiness_snapshot_path", "{path:?}");
    }
    assert_eq!(f.names(), ["inner"]);
}

#[test]
fn only_an_owner_only_folder_is_accepted() {
    let f = Folder::new();
    for (n, bits) in [0o755, 0o750, 0o710, 0o701, 0o770, 0o707, 0o777, 0o1777].into_iter().enumerate() {
        let folder = f.inner(&format!("open-{n}"), bits);
        let path = folder.join("snapshot.json");
        assert_eq!(write(&path), Err("readiness_snapshot_parent"), "{bits:o}");
        assert!(names(&folder).is_empty());
        // The same file is readable only once the folder is closed.
        plant(&path, &canonical());
        assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_parent", "{bits:o}");
        fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
        assert!(read(&path).is_ok());
    }
    // Missing, and not a folder at all.
    plant(&f.path.join("plain"), b"x");
    for parent in ["missing", "missing/deeper", "plain"] {
        let path = f.path.join(parent).join("snapshot.json");
        assert_eq!(write(&path), Err("readiness_snapshot_parent"), "{parent}");
        assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_parent", "{parent}");
    }
    assert!(!f.path.join("missing").exists());
    // Root's, and open to all.
    assert_eq!(write(Path::new("/proc/snapshot.json")), Err("readiness_snapshot_parent"));
}

#[test]
fn a_folder_reached_through_a_link_is_refused() {
    let f = Folder::new();
    let real = f.inner("real", 0o700);
    fs::create_dir(real.join("deep")).unwrap();
    fs::set_permissions(real.join("deep"), Permissions::from_mode(0o700)).unwrap();
    symlink(&real, f.path.join("link")).unwrap();
    for (through, to) in [("link", "real"), ("link/deep", "real/deep")] {
        let (through, to) = (f.path.join(through).join("snapshot.json"), f.path.join(to).join("snapshot.json"));
        assert_eq!(write(&through), Err("readiness_snapshot_parent"));
        assert!(!to.exists());
        write(&to).unwrap();
        assert_eq!(read(&through).unwrap_err(), "readiness_snapshot_parent");
        assert!(read(&to).is_ok());
    }
}

#[test]
fn a_link_folder_or_pipe_at_the_destination_is_refused_and_untouched() {
    let f = Folder::new();
    let path = f.file();
    let target = f.path.join("target");
    plant(&target, &canonical());
    // To a perfectly good snapshot, and to nothing.
    for to in [target.clone(), f.path.join("nothing")] {
        symlink(&to, &path).unwrap();
        assert_eq!(write(&path), Err("readiness_snapshot_destination"));
        assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_custody");
        assert_eq!(fs::read_link(&path).unwrap(), to);
        fs::remove_file(&path).unwrap();
    }
    assert_eq!(fs::read(&target).unwrap(), canonical());
    assert!(!f.path.join("nothing").exists());

    fs::create_dir(&path).unwrap();
    assert_eq!(write(&path), Err("readiness_snapshot_destination"));
    assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_custody");
    assert!(names(&path).is_empty());
    fs::remove_dir(&path).unwrap();

    // Reading a pipe or socket must refuse, not wait.
    let _socket = std::os::unix::net::UnixListener::bind(&path).unwrap();
    assert_eq!(write(&path), Err("readiness_snapshot_destination"));
    assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_custody");
    assert_eq!(f.names(), ["snapshot.json", "target"]);
}

#[test]
fn only_an_owner_only_file_with_one_name_is_read() {
    let f = Folder::new();
    let path = f.file();
    assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_missing");
    plant(&path, &canonical());
    for bits in [0o644, 0o640, 0o660, 0o604, 0o606, 0o666, 0o700, 0o400, 0o200, 0o000, 0o4600, 0o1600] {
        fs::set_permissions(&path, Permissions::from_mode(bits)).unwrap();
        assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_custody", "{bits:o}");
    }
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    assert!(read(&path).is_ok());
    fs::hard_link(&path, f.path.join("other-name")).unwrap();
    assert_eq!(read(&path).unwrap_err(), "readiness_snapshot_custody");
}

#[test]
fn another_users_folder_or_file_is_not_the_owners() {
    let f = Folder::new();
    write(&f.file()).unwrap();
    let (folder, file) = (fs::metadata(&f.path).unwrap(), fs::metadata(f.file()).unwrap());
    let uid = folder.uid();
    assert!(is_closed(&folder, uid) && !is_closed(&folder, uid + 1));
    assert!(is_private(&file, uid) && !is_private(&file, uid + 1));
    assert!(!is_closed(&file, uid) && !is_private(&folder, uid));
}

#[test]
fn an_oversized_file_is_refused_before_it_is_parsed() {
    let f = Folder::new();
    let path = f.file();
    for (len, why) in [
        (0, "readiness_snapshot_format"),
        (MAX_SNAPSHOT_BYTES, "readiness_snapshot_format"),
        (MAX_SNAPSHOT_BYTES + 1, "readiness_snapshot_too_large"),
        (MAX_SNAPSHOT_BYTES * 64, "readiness_snapshot_too_large"),
    ] {
        plant(&path, &vec![b' '; len]);
        assert_eq!(read(&path).unwrap_err(), why, "{len}");
    }
    assert_eq!(MAX_SNAPSHOT_BYTES, SNAPSHOT_LIMITS.max_bytes);
}

// ---- Whole or not at all ----

#[test]
fn a_new_snapshot_replaces_the_file_and_never_edits_it() {
    let f = Folder::new();
    let path = f.file();
    // Left readable by everyone: replaced by a file that is not.
    fs::write(&path, b"earlier").unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    let mut open = fs::File::open(&path).unwrap();
    fs::hard_link(&path, f.path.join("other-name")).unwrap();
    for _ in 0..5 {
        assert_eq!(write(&path), Ok(canonical().len()));
        assert_eq!(mode(&path), 0o600);
        assert_eq!(read(&path).unwrap().canonical_bytes(), canonical());
        assert_eq!(f.names(), ["other-name", "snapshot.json"]);
    }
    // Whoever had the earlier one still has it, whole.
    let mut earlier = String::new();
    std::io::Read::read_to_string(&mut open, &mut earlier).unwrap();
    assert_eq!(earlier, "earlier");
    assert_eq!(fs::read(f.path.join("other-name")).unwrap(), b"earlier");
}

#[test]
fn a_write_that_fails_removes_its_own_file_and_leaves_the_old_one() {
    let f = Folder::new();
    let path = f.file();
    let place = Place::open(&path).unwrap();
    // Given up after it was filled.
    let mut temp = Temp::create(&place).unwrap();
    temp.fill(b"half").unwrap();
    let made = f.names();
    assert!(made.len() == 1 && made[0].starts_with(".spudguard-snapshot-"), "{made:?}");
    assert_eq!(mode(&f.path.join(&made[0])), 0o600);
    drop(temp);
    assert!(f.names().is_empty());
    // Refused by the rename itself: a folder appeared there after the check.
    let mut temp = Temp::create(&place).unwrap();
    temp.fill(b"whole").unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(temp.put_in_place(), Err(Fault::Io));
    assert_eq!(f.names(), ["snapshot.json"]);
    assert!(names(&path).is_empty());
}

#[test]
fn swapping_the_folder_after_it_is_checked_changes_nothing() {
    let f = Folder::new();
    let folder = f.inner("folder", 0o700);
    let elsewhere = f.inner("elsewhere", 0o700);
    let place = Place::open(&folder.join("snapshot.json")).unwrap();
    fs::rename(&folder, f.path.join("moved")).unwrap();
    symlink(&elsewhere, &folder).unwrap();
    let mut temp = Temp::create(&place).unwrap();
    temp.fill(b"whole").unwrap();
    temp.put_in_place().unwrap();
    assert!(names(&elsewhere).is_empty());
    assert_eq!(names(&f.path.join("moved")), ["snapshot.json"]);
}

// ---- What a snapshot says ----

#[test]
fn every_report_the_gate_makes_is_filed_and_read_back_as_it_was() {
    let f = Folder::new();
    let path = f.file();
    let mut reports: Vec<_> = ACTING.into_iter().map(|class| run(&proposal(), &ready(class))).collect();
    assert!(reports.iter().all(|r| r.verdict() == ReadinessVerdict::AllowForApproval));
    reports.push(run(&proposal(), &ready(ActionClass::ExactUndoFix)));
    reports.extend(NEVER.into_iter().map(|never| {
        let mut req = ready(ActionClass::IsolateGuest);
        req.action = RequestedAction::Never(never);
        run(&proposal(), &req)
    }));
    reports.push(held());
    reports.push(largest());
    // Every problem with the clock and the proposal's timing.
    let req = ready(ActionClass::IsolateGuest);
    reports.push(run_at(&proposal(), &req, &ClockReading::Unknown));
    reports.push(run_at(&proposal(), &req, &at(0)));
    let mut unqualified = ready(ActionClass::IsolateGuest);
    unqualified.telemetry.clock_offset_secs = None;
    reports.push(run(&proposal(), &unqualified));
    for (created, end) in [
        (NOW - 60, None),
        (NOW - 60, Some(NOW - 61)),
        (NOW - 60, Some(NOW - 1)),
        (NOW - 60, Some(NOW + MAX_PROPOSAL_AGE_SECS)),
        (NOW - MAX_PROPOSAL_AGE_SECS - 1, Some(NOW + 1)),
        (NOW + 1, Some(NOW + 60)),
    ] {
        reports.push(run(&ProposalRef { created_at_secs: created, not_after_secs: end, ..proposal() }, &req));
    }
    let timing: std::collections::BTreeSet<_> =
        reports.iter().flat_map(ReadinessReport::blockers).map(|b| b.problem).collect();
    for problem in TIMING {
        assert!(timing.contains(problem.blocker().problem), "{problem:?}");
    }

    for report in reports {
        let bytes = report.canonical_bytes().unwrap();
        assert_eq!(write_readiness_snapshot_atomic(&path, &report).unwrap(), bytes.len());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let m = fs::symlink_metadata(&path).unwrap();
        assert!(m.is_file() && m.nlink() == 1);
        assert_eq!((mode(&path), m.uid()), (0o600, fs::metadata(&f.path).unwrap().uid()));
        let back = read(&path).unwrap();
        assert_eq!(back.canonical_bytes(), bytes);
        assert_eq!(back.recorded_verdict(), report.verdict());
        assert_eq!(back.valid_before_secs(), report.valid_before_secs());
        assert_eq!(back.evaluated_at_secs(), report.evaluated_at_secs);
        assert_eq!(*back.case_id(), proposal().case_id);
        assert_eq!(f.names(), ["snapshot.json"]);
    }
}

#[test]
fn every_code_of_the_gate_is_a_code_a_snapshot_may_have() {
    for check in Check::ALL {
        for problem in preflight::Problem::ALL {
            let subject = (check == Check::Dependents).then(|| "app-1".to_owned());
            let b = Blocker::from(&PreflightFinding { check, problem, subject });
            let raw = RawBlocker {
                domain: b.domain.into(),
                check: b.check.into(),
                problem: b.problem.into(),
                effect: b.effect.into(),
                subject: b.subject.clone(),
                reason: b.reason.into(),
            };
            assert_eq!(raw.known(), Ok(b.clone()));
            let moved = if b.subject.is_some() { None } else { Some("app-1".to_owned()) };
            assert!(RawBlocker { subject: moved, ..raw }.known().is_err());
        }
    }
}

/// `report` with one member changed, written out canonically again.
fn edited(report: &ReadinessReport, key: &str, to: Value) -> Vec<u8> {
    let Ok(Value::Object(mut members)) = strict::parse(&report.canonical_bytes().unwrap(), &SNAPSHOT_LIMITS) else {
        panic!("not an object")
    };
    members.insert(key.to_owned(), to);
    spud_proto::canonical::to_vec(&Value::Object(members))
}

fn json(text: &str) -> Value {
    strict::parse(text.as_bytes(), &Limits::MANIFEST).unwrap()
}

#[test]
fn a_file_that_claims_more_than_the_gate_said_is_refused() {
    let f = Folder::new();
    let path = f.file();
    let refused = run(&proposal(), &ready(ActionClass::ExactUndoFix));
    let unknown = run_at(&proposal(), &ready(ActionClass::IsolateGuest), &ClockReading::Unknown);
    let blocker = r#"{"check":"console_health","domain":"management","effect":"hold","problem":"unknown","reason":"REASON","subject":null}"#
        .replace("REASON", preflight::Problem::Unknown.reason());
    let blockers = |b: &str| json(&format!("[{b}]"));
    let cases: Vec<(&str, Vec<u8>)> = vec![
        // It is not an approval, whatever it says.
        (AUTHORITY, edited(&allow(), "grants_authority", true.into())),
        (AUTHORITY, edited(&allow(), "execution_available", true.into())),
        (AUTHORITY, edited(&allow(), "requires_owner_signature", false.into())),
        (AUTHORITY, edited(&allow(), "read_only", false.into())),
        (AUTHORITY, edited(&allow(), "remaining_gates", json("[]"))),
        // The verdict is what the blockers make it.
        (CONTRADICTION, edited(&held(), "verdict", "allow_for_approval".into())),
        (CONTRADICTION, edited(&held(), "verdict", "refuse".into())),
        (CONTRADICTION, edited(&refused, "verdict", "hold".into())),
        (CONTRADICTION, edited(&held(), "blockers", json("[]"))),
        (CONTRADICTION, edited(&allow(), "blockers", blockers(&blocker))),
        (CONTRADICTION, edited(&held(), "omitted_blockers", 1.into())),
        // A class that may not act is only ever refused.
        (CONTRADICTION, edited(&allow(), "action", "exact_undo_fix".into())),
        // An allow is evaluated, ends, and ends in time; nothing else ends.
        (CONTRADICTION, edited(&allow(), "valid_before_secs", Value::Null)),
        (CONTRADICTION, edited(&allow(), "valid_before_secs", NOW.into())),
        (CONTRADICTION, edited(&allow(), "valid_before_secs", (NOW + MAX_PROPOSAL_AGE_SECS + 2).into())),
        (CONTRADICTION, edited(&allow(), "evaluated_at_secs", Value::Null)),
        (CONTRADICTION, edited(&allow(), "dependencies_evaluated", false.into())),
        (CONTRADICTION, edited(&held(), "valid_before_secs", (NOW + 1).into())),
        (CONTRADICTION, edited(&unknown, "evaluated_at_secs", NOW.into())),
        // The obligations are the action's own.
        (CONTRADICTION, edited(&allow(), "recovery_obligations", json("[]"))),
        (CONTRADICTION, edited(&allow(), "action", "collect_evidence".into())),
        // Codes and sentences are the gate's own.
        (UNSUPPORTED, edited(&allow(), "schema", "spudguard.action-readiness.v2".into())),
        (UNSUPPORTED, edited(&allow(), "privacy", "public".into())),
        (UNSUPPORTED, edited(&allow(), "verdict", "approved".into())),
        (UNSUPPORTED, edited(&allow(), "action", "reimage_everything".into())),
        (UNSUPPORTED, edited(&held(), "blockers", blockers(&blocker.replace("management", "recovery")))),
        (UNSUPPORTED, edited(&held(), "blockers", blockers(&blocker.replace("Nothing verified", "Nothing at all")))),
        (UNSUPPORTED, edited(&held(), "blockers", blockers(&blocker.replace("hold", "refuse")))),
        (CONTRADICTION, edited(&held(), "blockers", blockers(&blocker.replace("null", "\"app-1\"")))),
        // Shape and bounds.
        (FORMAT, edited(&allow(), "extra", true.into())),
        (FORMAT, edited(&allow(), "case_id", "case".into())),
        (FORMAT, edited(&allow(), "proposal_digest", Sha256Hex::zero().as_str().into())),
        (FORMAT, edited(&allow(), "target_digest", "x".into())),
        (FORMAT, edited(&unknown, "evaluated_at_secs", 0.into())),
        (FORMAT, edited(&allow(), "omitted_blockers", (-1).into())),
        (FORMAT, [canonical().as_slice(), b"\n"].concat()),
        (FORMAT, [b" ", canonical().as_slice()].concat()),
        (FORMAT, canonical()[..canonical().len() - 1].to_vec()),
        (FORMAT, String::from_utf8(canonical()).unwrap().replace("\"read_only\":", "\"read_only\": ").into_bytes()),
        (FORMAT, String::from_utf8(canonical()).unwrap().replace("\"omitted_blockers\":0,", "").into_bytes()),
        (FORMAT, b"null".to_vec()),
    ];
    for (why, bytes) in cases {
        assert_ne!(bytes, canonical());
        plant(&path, &bytes);
        assert_eq!(read(&path).unwrap_err(), why, "{}", String::from_utf8_lossy(&bytes));
    }
    // Nothing else about the file was wrong.
    assert_eq!(edited(&allow(), "read_only", true.into()), canonical());
    plant(&path, &canonical());
    assert!(read(&path).is_ok());
}

/// The gate cannot make these. If it ever did, nothing is written and the last good one stays.
#[test]
fn a_report_that_does_not_hold_together_is_never_filed() {
    let f = Folder::new();
    let path = f.file();
    let refused = run(&proposal(), &ready(ActionClass::ExactUndoFix));
    write_readiness_snapshot_atomic(&path, &refused).unwrap();
    let before = (fs::read(&path).unwrap(), fs::metadata(&path).unwrap().ino());
    type Forge = fn(&mut ReadinessReport);
    let forgeries: [(&str, Forge); 6] = [
        (AUTHORITY, |r| r.grants_authority = true),
        (AUTHORITY, |r| r.requires_owner_signature = false),
        (CONTRADICTION, |r| r.verdict = ReadinessVerdict::Hold),
        (CONTRADICTION, |r| r.valid_before_secs = None),
        (FORMAT, |r| r.proposal_digest = Sha256Hex::zero()),
        ("readiness_too_large", |r| {
            let b = held().blockers[0].clone();
            r.blockers = vec![Blocker { subject: Some("x".repeat(MAX_SNAPSHOT_BYTES)), ..b }];
        }),
    ];
    for (why, forge) in forgeries {
        let mut report = allow();
        forge(&mut report);
        assert_eq!(write_readiness_snapshot_atomic(&path, &report).unwrap_err().code(), why);
        assert_eq!((fs::read(&path).unwrap(), fs::metadata(&path).unwrap().ino()), before);
        assert_eq!(f.names(), ["snapshot.json"]);
    }
}

#[test]
fn codes_are_well_formed() {
    use Fault::{Custody, Destination, Io, Missing, Parent, TooLarge};
    for fault in [Fault::Path, Parent, Destination, Missing, Custody, TooLarge, Io] {
        assert!(Rejected::is_valid_code(refused(fault).code()), "{fault:?}");
    }
    for code in [FORMAT, UNSUPPORTED, AUTHORITY, CONTRADICTION] {
        assert!(Rejected::is_valid_code(code), "{code}");
    }
}

proptest::proptest! {
    #[test]
    fn the_parser_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY, 0..2000)) {
        let _ = ReadinessSnapshot::parse(raw);
    }
}
