//! Tests of the recovery snapshot file.

use super::super::tests::{CLASSES, CREDENTIAL, Incident};
use super::super::{CredentialRotation, HostContainment, evaluate};
use super::file::{Fault, Place, Temp, is_closed, is_private};
use super::*;
use spud_proto::Value;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

/// Released, with everything verified but the credential.
fn pending(i: &Incident, class: IncidentClass) -> RecoveryChecklist {
    let mut r = i.complete(class);
    r.credentials.insert(CREDENTIAL.into(), CredentialRotation::Pending);
    i.run(&r)
}

fn recovered(i: &Incident) -> RecoveryChecklist {
    i.run(&i.complete(IncidentClass::CredentialAccess))
}

/// The one incident the file tests use. (A plan's identifier is random, so it is made once.)
fn sample() -> RecoveryChecklist {
    static SAMPLE: std::sync::OnceLock<RecoveryChecklist> = std::sync::OnceLock::new();
    SAMPLE.get_or_init(|| pending(&Incident::plain(), IncidentClass::CredentialAccess)).clone()
}

fn canonical() -> Vec<u8> {
    sample().canonical_bytes().to_vec()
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
    write_recovery_snapshot_atomic(path, &sample()).map_err(|e| e.code())
}

fn read(path: &Path) -> Result<RecoverySnapshot, &'static str> {
    read_recovery_snapshot_bounded(path).map_err(|e| e.code())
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
        assert_eq!(write(Path::new(&path)), Err("recovery_snapshot_path"), "{path:?}");
        assert_eq!(read(Path::new(&path)).unwrap_err(), "recovery_snapshot_path", "{path:?}");
    }
    assert_eq!(f.names(), ["inner"]);
}

#[test]
fn only_an_owner_only_folder_is_accepted() {
    let f = Folder::new();
    for (n, bits) in [0o755, 0o750, 0o710, 0o701, 0o770, 0o707, 0o777, 0o1777].into_iter().enumerate() {
        let folder = f.inner(&format!("open-{n}"), bits);
        let path = folder.join("snapshot.json");
        assert_eq!(write(&path), Err("recovery_snapshot_parent"), "{bits:o}");
        assert!(names(&folder).is_empty());
        // The same file is readable only once the folder is closed.
        plant(&path, &canonical());
        assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_parent", "{bits:o}");
        fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
        assert!(read(&path).is_ok());
    }
    // Missing, and not a folder at all.
    plant(&f.path.join("plain"), b"x");
    for parent in ["missing", "missing/deeper", "plain"] {
        let path = f.path.join(parent).join("snapshot.json");
        assert_eq!(write(&path), Err("recovery_snapshot_parent"), "{parent}");
        assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_parent", "{parent}");
    }
    assert!(!f.path.join("missing").exists());
    // Root's, and open to all.
    assert_eq!(write(Path::new("/proc/snapshot.json")), Err("recovery_snapshot_parent"));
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
        assert_eq!(write(&through), Err("recovery_snapshot_parent"));
        assert!(!to.exists());
        write(&to).unwrap();
        assert_eq!(read(&through).unwrap_err(), "recovery_snapshot_parent");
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
        assert_eq!(write(&path), Err("recovery_snapshot_destination"));
        assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_custody");
        assert_eq!(fs::read_link(&path).unwrap(), to);
        fs::remove_file(&path).unwrap();
    }
    assert_eq!(fs::read(&target).unwrap(), canonical());
    assert!(!f.path.join("nothing").exists());

    fs::create_dir(&path).unwrap();
    assert_eq!(write(&path), Err("recovery_snapshot_destination"));
    assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_custody");
    assert!(names(&path).is_empty());
    fs::remove_dir(&path).unwrap();

    // Reading a pipe or socket must refuse, not wait.
    let _socket = std::os::unix::net::UnixListener::bind(&path).unwrap();
    assert_eq!(write(&path), Err("recovery_snapshot_destination"));
    assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_custody");
    assert_eq!(f.names(), ["snapshot.json", "target"]);
}

#[test]
fn only_an_owner_only_file_with_one_name_is_read() {
    let f = Folder::new();
    let path = f.file();
    assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_missing");
    plant(&path, &canonical());
    for bits in [0o644, 0o640, 0o660, 0o604, 0o606, 0o666, 0o700, 0o400, 0o200, 0o000, 0o4600, 0o1600] {
        fs::set_permissions(&path, Permissions::from_mode(bits)).unwrap();
        assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_custody", "{bits:o}");
    }
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    assert!(read(&path).is_ok());
    fs::hard_link(&path, f.path.join("other-name")).unwrap();
    assert_eq!(read(&path).unwrap_err(), "recovery_snapshot_custody");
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
        (0, "recovery_snapshot_format"),
        (MAX_SNAPSHOT_BYTES, "recovery_snapshot_format"),
        (MAX_SNAPSHOT_BYTES + 1, "recovery_snapshot_too_large"),
        (MAX_SNAPSHOT_BYTES * 64, "recovery_snapshot_too_large"),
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

/// File it, then hold the file and what is read back to it exactly.
fn files_exactly(f: &Folder, c: &RecoveryChecklist) -> RecoverySnapshot {
    let path = f.file();
    assert_eq!(write_recovery_snapshot_atomic(&path, c).unwrap(), c.canonical_bytes().len());
    assert_eq!(fs::read(&path).unwrap(), c.canonical_bytes());
    let m = fs::symlink_metadata(&path).unwrap();
    assert!(m.is_file() && m.nlink() == 1);
    assert_eq!((mode(&path), m.uid()), (0o600, fs::metadata(&f.path).unwrap().uid()));
    assert_eq!(f.names(), ["snapshot.json"]);
    let back = read(&path).unwrap();
    assert_eq!(back.canonical_bytes(), c.canonical_bytes());
    assert_eq!(back.recorded_status(), c.status());
    assert_eq!((back.items(), back.credentials()), (c.items(), c.credentials()));
    back
}

#[test]
fn every_checklist_the_evaluator_makes_is_filed_and_read_back_as_it_was() {
    let f = Folder::new();
    let i = Incident::plain();
    for class in CLASSES {
        let complete = i.complete(class);
        let mut contained = complete.clone();
        contained.containment = HostContainment::Contained;
        let mut no_word = complete.clone();
        no_word.containment = HostContainment::Unknown;
        let mut no_baseline = complete.clone();
        no_baseline.baseline = None;
        let mut silent = complete.clone();
        silent.credentials.clear();
        let mut excused = complete.clone();
        excused.credentials.insert(CREDENTIAL.into(), i.excused(NotRequiredReason::ConfirmedAuthorizedTest));
        for (record, status) in [
            (&complete, Some(RecoveryStatus::FullyRecovered)),
            (&contained, Some(RecoveryStatus::ContainmentActive)),
            (&no_word, Some(RecoveryStatus::Incomplete)),
            (&no_baseline, Some(RecoveryStatus::Incomplete)),
            (&silent, Some(RecoveryStatus::ContainmentReleasedCredentialsPending)),
            // Recovered for some classes and pending for the others.
            (&excused, None),
        ] {
            let back = files_exactly(&f, &i.run(record));
            assert!(status.is_none_or(|s| s == back.recorded_status()), "{class:?} {status:?}");
            assert_eq!((back.case_id(), back.evaluated_at()), (&i.case, Some(i.now)));
            // No clock, and no plan.
            assert_eq!(files_exactly(&f, &i.run_at(record, None)).evaluated_at(), None);
            files_exactly(&f, &evaluate(&i.case, None, record, Some(i.now)).unwrap());
            files_exactly(&f, &evaluate(&i.case, None, record, None).unwrap());
        }
    }
}

#[test]
fn the_largest_checklist_is_filed() {
    use crate::proposal::HumanTaskKind;
    let long = |n: usize| format!("{n:0>MAX_REFERENCE_LEN$}");
    let tasks: Vec<_> = (0..MAX_HUMAN_TASKS).map(long).collect();
    let tasks: Vec<_> = tasks.iter().map(|r| (HumanTaskKind::RotateCredential, r.as_str(), true)).collect();
    let i = Incident::with_tasks(&tasks);
    let mut r = i.complete(IncidentClass::HostQuarantine);
    r.classes = CLASSES.into();
    let excused = i.excused(NotRequiredReason::ConfirmedAuthorizedTest);
    r.credentials = (100..100 + MAX_CREDENTIALS).map(|n| (long(n), excused.clone())).collect();
    let back = files_exactly(&Folder::new(), &i.run(&r));
    assert_eq!(back.credentials().len(), MAX_REFERENCES);
}

// ---- A released host is not a recovered one ----

#[test]
fn released_with_credentials_pending_is_filed_and_read_as_exactly_that() {
    let f = Folder::new();
    let i = Incident::plain();
    for class in CLASSES {
        // Over a "fully recovered" file, as after a credential turns out not to be rotated.
        assert_eq!(files_exactly(&f, &recovered(&i)).recorded_status(), RecoveryStatus::FullyRecovered);
        let c = pending(&i, class);
        assert_eq!(c.status(), RecoveryStatus::ContainmentReleasedCredentialsPending);
        let back = files_exactly(&f, &c);
        assert_eq!(back.recorded_status(), RecoveryStatus::ContainmentReleasedCredentialsPending, "{class:?}");
        let text = String::from_utf8(fs::read(f.file()).unwrap()).unwrap();
        assert!(text.contains(r#""status":"containment_released_credentials_pending""#));
        assert!(text.contains(r#""fully_recovered":false"#));
        assert!(!text.contains(r#""status":"fully_recovered""#));
        let [credential] = back.credentials() else { panic!("{:?}", back.credentials()) };
        assert_eq!(credential.reference, CREDENTIAL);
        assert_eq!((credential.state, credential.problem), (ItemState::Pending, Some(Problem::RotationPending)));
        // Filing it again, and once more, changes nothing.
        assert_eq!(files_exactly(&f, &c), back);
    }
}

/// `checklist`'s value with the member at `path` changed.
fn changed(checklist: &RecoveryChecklist, path: &[&str], to: Value) -> Value {
    let mut value = checklist.as_value().clone();
    set(&mut value, path, to);
    value
}

fn set(value: &mut Value, path: &[&str], to: Value) {
    match (value, path) {
        (value, []) => *value = to,
        (Value::Object(members), [key, rest @ ..]) => {
            set(members.entry((*key).to_owned()).or_insert(Value::Null), rest, to);
        }
        (Value::Array(all), [n, rest @ ..]) => set(&mut all[n.parse::<usize>().unwrap()], rest, to),
        _ => panic!("no such member"),
    }
}

/// Every way of passing an unsettled credential off as a recovery, as the value of a file and
/// of a checklist.
fn lies() -> Vec<Value> {
    let i = Incident::plain();
    let c = pending(&i, IncidentClass::CredentialAccess);
    let status = changed(&c, &["status"], "fully_recovered".into());
    let mut both = status.clone();
    set(&mut both, &["fully_recovered"], true.into());
    let verified = |mut v: Value, at: &[&str]| {
        set(&mut v, &[at, &["state"]].concat(), "verified".into());
        set(&mut v, &[at, &["problem"]].concat(), Value::Null);
        v
    };
    let item = verified(both.clone(), &["items", "7"]);
    let mut summary = item.clone();
    set(&mut summary, &["credentials", "state"], "verified".into());
    let mut none_named = summary.clone();
    set(&mut none_named, &["credentials", "references"], Value::Array(Vec::new()));
    let mut excused = summary.clone();
    for (key, to) in [("state", Value::from("not_required")), ("problem", Value::Null)] {
        set(&mut excused, &["credentials", "references", "0", key], to.clone());
        set(&mut excused, &["items", "7", key], to);
    }
    set(&mut excused, &["credentials", "state"], "not_required".into());
    let mut with_reason = excused.clone();
    let reason = NotRequiredReason::ConfirmedAuthorizedTest.code();
    set(&mut with_reason, &["credentials", "references", "0", "not_required_reason"], reason.into());
    vec![
        // The status, the flag, the item, the summary; and no credential named at all.
        status,
        changed(&c, &["fully_recovered"], true.into()),
        both,
        item,
        summary,
        none_named,
        // Called not required, for no reason and for one this incident does not accept.
        excused,
        with_reason,
        // Softened to something less alarming.
        changed(&c, &["status"], "incomplete".into()),
        changed(&c, &["status"], "containment_active".into()),
        // "Pending" with nothing said to be pending.
        changed(&c, &["items", "7", "problem"], Value::Null),
        changed(&c, &["credentials", "references", "0", "problem"], Value::Null),
    ]
}

#[test]
fn a_pending_credential_passed_off_as_recovered_is_never_read() {
    let f = Folder::new();
    for value in lies() {
        plant(&f.file(), &spud_proto::canonical::to_vec(&value));
        assert_eq!(read(&f.file()).unwrap_err(), CONTRADICTION, "{value:?}");
    }
}

/// The evaluator cannot make these. If it ever did, nothing is written and the last good one
/// stays.
#[test]
fn a_checklist_that_does_not_hold_together_is_never_filed() {
    let f = Folder::new();
    let path = f.file();
    let good = sample();
    files_exactly(&f, &good);
    let before = fs::metadata(&path).unwrap().ino();
    let forge = |value: Value| {
        let canonical = spud_proto::canonical::to_vec(&value);
        RecoveryChecklist { value, canonical, ..good.clone() }
    };
    let mut forgeries: Vec<_> = lies().into_iter().map(|v| (CONTRADICTION, forge(v))).collect();
    forgeries.push((AUTHORITY, forge(changed(&good, &["can_release"], true.into()))));
    // Good bytes, for something other than what the checklist says.
    let i = Incident::plain();
    forgeries.push((CONTRADICTION, RecoveryChecklist { canonical: recovered(&i).canonical, ..good.clone() }));
    forgeries.push((CONTRADICTION, RecoveryChecklist { status: RecoveryStatus::FullyRecovered, ..good.clone() }));
    let oversized = vec![b' '; MAX_SNAPSHOT_BYTES + 1];
    forgeries.push(("recovery_snapshot_too_large", RecoveryChecklist { canonical: oversized, ..good.clone() }));
    for (why, forgery) in forgeries {
        let err = write_recovery_snapshot_atomic(&path, &forgery).unwrap_err();
        assert_eq!(err.code(), why, "{:?}", forgery.value);
        assert_eq!(fs::read(&path).unwrap(), good.canonical_bytes());
        assert_eq!(fs::metadata(&path).unwrap().ino(), before);
        assert_eq!(f.names(), ["snapshot.json"]);
    }
}

#[test]
fn a_file_that_claims_more_than_the_evaluator_said_is_refused() {
    let f = Folder::new();
    let path = f.file();
    let i = Incident::plain();
    let (p, r) = (sample(), recovered(&i));
    let no_clock = i.run_at(&i.complete(IncidentClass::CredentialAccess), None);
    let no_plan = evaluate(&i.case, None, &i.complete(IncidentClass::CredentialAccess), Some(i.now)).unwrap();
    let verified = |c: &RecoveryChecklist, n: &str| {
        let mut v = changed(c, &["items", n, "state"], "verified".into());
        set(&mut v, &["items", n, "problem"], Value::Null);
        v
    };
    let list = |codes: &[&str]| Value::Array(codes.iter().map(|c| Value::from(*c)).collect());
    let cases: Vec<(&str, Value)> = vec![
        (AUTHORITY, changed(&p, &["read_only"], false.into())),
        (AUTHORITY, changed(&p, &["execution_available"], true.into())),
        (AUTHORITY, changed(&p, &["can_release"], true.into())),
        (AUTHORITY, changed(&p, &["closes_case"], true.into())),
        (AUTHORITY, changed(&p, &["host_containment", "establishes_credential_safety"], true.into())),
        (AUTHORITY, changed(&p, &["credentials", "closed_by_host_release"], true.into())),
        (UNSUPPORTED, changed(&p, &["schema"], "spudguard.recovery-checklist.v2".into())),
        (UNSUPPORTED, changed(&p, &["privacy"], "public".into())),
        (UNSUPPORTED, changed(&p, &["limitations"], list(&[]))),
        (UNSUPPORTED, changed(&p, &["status"], "recovered".into())),
        (UNSUPPORTED, changed(&p, &["incident_classes"], list(&["harmless"]))),
        (UNSUPPORTED, changed(&p, &["items", "0", "item"], "fix_applied".into())),
        (UNSUPPORTED, changed(&p, &["items", "7", "state"], "fine".into())),
        (UNSUPPORTED, changed(&p, &["items", "7", "problem"], "nothing".into())),
        (UNSUPPORTED, changed(&p, &["items"], list(&[]))),
        (UNSUPPORTED, changed(&p, &["credentials", "indicated_by"], list(&["a_hunch"]))),
        (CONTRADICTION, changed(&p, &["incident_classes"], list(&[]))),
        (CONTRADICTION, changed(&p, &["incident_classes"], list(&["unclassified", "credential_access"]))),
        (CONTRADICTION, changed(&r, &["fully_recovered"], false.into())),
        (CONTRADICTION, changed(&r, &["host_containment", "release"], "pending".into())),
        (CONTRADICTION, changed(&r, &["credentials", "state"], "pending".into())),
        (CONTRADICTION, changed(&r, &["evaluated_at"], Value::Null)),
        (CONTRADICTION, changed(&r, &["items", "3", "state"], "not_required".into())),
        (CONTRADICTION, changed(&r, &["items", "3", "problem"], "receipt_missing".into())),
        (CONTRADICTION, changed(&r, &["proposal_digest"], Value::Null)),
        (CONTRADICTION, changed(&r, &["target_digest"], Value::Null)),
        (CONTRADICTION, changed(&r, &["credentials", "indicated_by"], Value::Null)),
        (CONTRADICTION, verified(&no_clock, "3")),
        (CONTRADICTION, verified(&no_plan, "0")),
        (CONTRADICTION, verified(&no_plan, "3")),
        (FORMAT, changed(&p, &["extra"], true.into())),
        (FORMAT, changed(&p, &["case_id"], "case".into())),
        (FORMAT, changed(&p, &["proposal_digest"], "x".into())),
        (FORMAT, changed(&p, &["evaluated_at"], 0.into())),
        (FORMAT, changed(&p, &["credentials", "references", "0", "reference"], "two words".into())),
        (FORMAT, changed(&p, &["credentials", "references", "0", "note"], "x".into())),
    ];
    for (why, value) in cases {
        plant(&path, &spud_proto::canonical::to_vec(&value));
        assert_eq!(read(&path).unwrap_err(), why, "{value:?}");
    }
    let good = canonical();
    for bytes in [
        [good.as_slice(), b"\n"].concat(),
        [b" ", good.as_slice()].concat(),
        good[..good.len() - 1].to_vec(),
        String::from_utf8(good.clone()).unwrap().replace("\"read_only\":", "\"read_only\": ").into_bytes(),
        String::from_utf8(good.clone()).unwrap().replace("\"not_required_reason\":null,", "").into_bytes(),
        b"null".to_vec(),
    ] {
        assert_ne!(bytes, good);
        plant(&path, &bytes);
        assert_eq!(read(&path).unwrap_err(), FORMAT);
    }
    plant(&path, &good);
    assert!(read(&path).is_ok());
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
        let _ = RecoverySnapshot::parse(raw);
    }
}
