//! Tests for the report files: what is written and read back, and every path, directory, file and
//! report that is refused (made-up ids and documentation addresses only).

use super::*;
use crate::custody_audit::{AuditLimits, AuditOptions, Companion, Reason, ScanLimit, Status, audit_case_custody};
use crate::queue::ReadOnlyQueue;
use crate::retrospective::{LinkKind, link_from_store};
use crate::testkit;
use std::collections::BTreeMap;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

fn cid(n: u32) -> String {
    format!("evt-{n:064x}")
}

/// A state directory with a queue, and beside it a private directory for snapshots.
struct Lab {
    root: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let lab = Lab { root: testkit::dir() };
        lab.mkdir("state", 0o700);
        lab.mkdir("out", 0o700);
        drop(testkit::queue(&lab.path("state/queue.sqlite")));
        lab
    }
    /// Three cases: 1 and 2 share an address and a rule and are close in time.
    fn linked() -> Self {
        let lab = Lab::new();
        let db = Connection::open(lab.path("state/queue.sqlite")).unwrap();
        for (n, ip, rule, at) in
            [(1, "192.0.2.10", "5712", 5000.0), (2, "192.0.2.10", "5712", 5060.5), (3, "198.51.100.7", "203", 90_000.0)]
        {
            let body = Value::Object(spud_proto::map_of([
                ("event_id", Value::from(cid(n))),
                ("src_ip", Value::from(ip)),
                ("signature_id", Value::from(rule)),
                ("observed_at", Value::Number(spud_proto::value::Number::from_f64(at).unwrap())),
                ("detector_severity", Value::from("high")),
            ]));
            db.execute(
                "INSERT INTO events(id,body,body_digest,priority,created,updated,state) VALUES(?1,?2,?3,75,1000.5,1000.5,'needs_review')",
                rusqlite::params![cid(n), canonical::to_string(&body), digest::digest_value(&body).as_str()],
            )
            .unwrap();
        }
        lab
    }
    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
    fn mkdir(&self, name: &str, mode: u32) -> PathBuf {
        let path = self.path(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        chmod(&path, mode);
        path
    }
    fn reader(&self) -> ReadOnlyQueue {
        ReadOnlyQueue::open(&self.path("state/queue.sqlite"), false).unwrap()
    }
    /// Names in the snapshot directory: shows a temporary left behind.
    fn out(&self) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(self.path("out")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }
    /// SHA-256 of every file of the state directory.
    fn state(&self) -> BTreeMap<PathBuf, String> {
        let files = fs::read_dir(self.path("state")).unwrap().map(|e| e.unwrap().path());
        files.map(|p| (p.clone(), digest::sha256_hex(&fs::read(&p).unwrap()).as_str().to_owned())).collect()
    }
    fn retrospective(&self, ns: &[u32]) -> RetrospectiveReport {
        link_from_store(crate::CaseSource::conn(&self.reader()), &req(ns)).unwrap()
    }
    fn custody(&self) -> CustodyReport {
        audit_case_custody(crate::CaseSource::conn(&self.reader()), &audit_options()).unwrap()
    }
}

fn audit_options<'a>() -> AuditOptions<'a> {
    AuditOptions {
        archive: Companion::Absent,
        segments: Companion::Absent,
        ledger: Companion::Absent,
        ..Default::default()
    }
}

/// The kinds a stored case can show without a machine name.
fn req(ns: &[u32]) -> RetrospectiveRequest {
    RetrospectiveRequest {
        case_ids: ns.iter().map(|n| cid(*n)).collect(),
        link_kinds: Some(vec![LinkKind::SharedSourceIp, LinkKind::SharedRuleId, LinkKind::OverlappingTimeWindow]),
        ..Default::default()
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn put(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    chmod(path, mode);
}

fn code<T: std::fmt::Debug>(result: Result<T>) -> &'static str {
    result.unwrap_err().code()
}

// ---- retrospective ----

#[test]
fn an_export_writes_the_whole_report_and_leaves_the_store_as_it_was() {
    let lab = Lab::linked();
    let (out, state, store) = (lab.path("out/related.json"), lab.path("state"), lab.state());
    let reader = lab.reader();
    let conn = crate::CaseSource::conn(&reader);
    let export = |ns: &[u32]| export_retrospective_from_store(conn, &req(ns), &out, &[&state]).unwrap();

    let report = export(&[2, 1, 3]);
    assert_eq!(report, link_from_store(conn, &req(&[1, 2, 3])).unwrap());
    assert!(!report.incomplete, "{:?}", report.bounds_hit);
    let kinds: Vec<LinkKind> = report.links.iter().map(|l| l.kind).collect();
    assert_eq!(kinds, [LinkKind::SharedSourceIp, LinkKind::SharedRuleId, LinkKind::OverlappingTimeWindow]);
    assert_eq!(mode(&out), 0o600);
    let first = fs::read(&out).unwrap();
    assert_eq!(first, canonical::to_vec_serialize(&report).unwrap());
    assert_eq!(read_retrospective_snapshot_bytes_bounded(&out).unwrap(), first);

    // The same selection, whatever its order, gives the same bytes.
    export(&[3, 1, 2]);
    assert_eq!(fs::read(&out).unwrap(), first);

    // Another selection replaces them, and what is missing stays said.
    let report = export(&[1, 9]);
    assert!(report.incomplete);
    let second = read_retrospective_snapshot_bytes_bounded(&out).unwrap();
    assert_ne!(second, first);
    let Value::Object(map) = strict::parse(&second, &RETROSPECTIVE_LIMITS).unwrap() else { unreachable!() };
    assert_eq!(map.get("incomplete"), Some(&Value::Bool(true)));
    assert_eq!(map.get("missing_case_ids"), Some(&Value::Array(vec![Value::from(cid(9))])));
    assert_eq!(write_retrospective_snapshot_atomic(&out, &report, &[]).unwrap(), second.len());

    assert_eq!((mode(&out), lab.out()), (0o600, vec!["related.json".to_owned()]), "no temporary is left");
    assert!(conn.is_autocommit(), "the read snapshot is closed");
    drop(reader);
    assert_eq!(lab.state(), store);
}

#[test]
fn an_export_needs_a_query_only_connection() {
    let lab = Lab::linked();
    let (out, db, store) = (lab.path("out/related.json"), lab.path("state/queue.sqlite"), lab.state());
    let export = |conn: &Connection| export_retrospective_from_store(conn, &req(&[1, 2]), &out, &[]);
    let conn = Connection::open(&db).unwrap();
    assert_eq!(code(export(&conn)), "store_not_read_only");
    assert_eq!((lab.out(), lab.state()), (vec![], store), "nothing is written anywhere");
    conn.pragma_update(None, "query_only", true).unwrap();
    export(&conn).unwrap();
}

#[test]
fn an_export_never_lands_beside_its_own_store() {
    let lab = Lab::linked();
    let store = lab.state();
    // A plain connection: spud-store does not know of this one and cannot refuse for us.
    let conn = Connection::open(lab.path("state/queue.sqlite")).unwrap();
    conn.pragma_update(None, "query_only", true).unwrap();
    for name in ["queue.sqlite", "queue.sqlite-wal", "related.json"] {
        let out = lab.path("state").join(name);
        assert_eq!(
            code(export_retrospective_from_store(&conn, &req(&[1, 2]), &out, &[])),
            "snapshot_in_forbidden_directory"
        );
    }
    assert_eq!(lab.state(), store);
    // Below it is the caller's to forbid.
    lab.mkdir("state/shown", 0o700);
    let out = lab.path("state/shown/related.json");
    export_retrospective_from_store(&conn, &req(&[1, 2]), &out, &[]).unwrap();
    let state = lab.path("state");
    assert_eq!(
        code(export_retrospective_from_store(&conn, &req(&[1, 2]), &out, &[&state])),
        "snapshot_in_forbidden_directory"
    );
}

#[test]
fn a_retrospective_report_the_console_would_refuse_is_not_written() {
    let lab = Lab::linked();
    let out = lab.path("out/related.json");
    let good = lab.retrospective(&[1, 2]);
    write_retrospective_snapshot_atomic(&out, &good, &[]).unwrap();
    let before = fs::read(&out).unwrap();

    let redigest = |mut r: RetrospectiveReport| {
        r.report_digest = retrospective::report_digest(&r).unwrap();
        r
    };
    let with_state = |n: usize| {
        let mut r = good.clone();
        r.cases[0].state = "s".repeat(n);
        redigest(r)
    };
    let altered = RetrospectiveReport { incomplete: true, ..good.clone() };
    let acting = redigest(RetrospectiveReport { execution: "block", ..good.clone() });
    let other = redigest(RetrospectiveReport { schema: "spudguard.other.v1", ..good.clone() });
    let reworded = redigest(RetrospectiveReport { statement: "One attacker.", ..good.clone() });
    for (report, want) in [
        (altered, "retrospective_snapshot_malformed"),
        (acting, "retrospective_snapshot_malformed"),
        (other, "retrospective_snapshot_malformed"),
        (reworded, "retrospective_snapshot_malformed"),
        (with_state(8193), "json_budget"),
        (with_state(MAX_RETROSPECTIVE_BYTES), "file_too_large"),
    ] {
        assert_eq!(code(write_retrospective_snapshot_atomic(&out, &report, &[])), want);
        assert_eq!((fs::read(&out).unwrap(), lab.out()), (before.clone(), vec!["related.json".to_owned()]));
    }
    write_retrospective_snapshot_atomic(&out, &with_state(8192), &[]).unwrap();
}

#[test]
fn a_retrospective_file_is_read_only_if_it_is_whole() {
    let lab = Lab::linked();
    let out = lab.path("out/related.json");
    write_retrospective_snapshot_atomic(&out, &lab.retrospective(&[1, 2]), &[]).unwrap();
    let good = fs::read_to_string(&out).unwrap();
    let custody = lab.custody().to_canonical_json().unwrap();
    for (text, want) in [
        (good.replace("\"incomplete\":false", "\"incomplete\":true"), "retrospective_snapshot_malformed"),
        (custody, "retrospective_snapshot_malformed"),
        ("[]".to_owned(), "retrospective_snapshot_malformed"),
        (format!("{good}\n"), "retrospective_snapshot_not_canonical"),
        (good[..good.len() - 1].to_owned(), "invalid_json"),
        (String::new(), "invalid_json"),
    ] {
        put(&out, text.as_bytes(), 0o600);
        assert_eq!(code(read_retrospective_snapshot_bytes_bounded(&out)), want, "{text}");
    }
    // One byte over is refused as such; at the bound it is read (and is no JSON).
    let file = fs::File::create(&out).unwrap();
    for (size, want) in [(MAX_RETROSPECTIVE_BYTES, "invalid_json"), (MAX_RETROSPECTIVE_BYTES + 1, "file_too_large")] {
        file.set_len(size as u64).unwrap();
        assert_eq!(code(read_retrospective_snapshot_bytes_bounded(&out)), want);
    }
}

// ---- custody audit ----

#[test]
fn a_custody_report_survives_its_file_whatever_it_says() {
    let lab = Lab::new();
    let out = lab.path("out/custody.json");
    let state = lab.path("state");
    let round = |report: &CustodyReport| {
        let written = write_custody_audit_snapshot_atomic(&out, report, &[&state]).unwrap();
        let bytes = fs::read(&out).unwrap();
        assert_eq!(bytes, report.to_canonical_json().unwrap().as_bytes());
        assert_eq!((written, mode(&out), lab.out()), (bytes.len(), 0o600, vec!["custody.json".to_owned()]));
        assert_eq!(&read_custody_audit_snapshot_bounded(&out).unwrap(), report);
    };

    let clean = lab.custody();
    assert_eq!((clean.status, clean.counts.total_anomalies), (Status::NoAnomaliesFound, 0));
    round(&clean);

    // Damaged, incomplete, cut short and not all checked, all at once.
    let q = testkit::queue(&lab.path("other.sqlite"));
    for n in 1..=3 {
        testkit::insert(&q, &cid(n), "incomplete");
    }
    q.db.pragma_update(None, "query_only", true).unwrap();
    let options = AuditOptions {
        ledger: Companion::NotChecked,
        limits: AuditLimits { max_findings: 1, max_incomplete: 1, max_rows: 2 },
        ..audit_options()
    };
    let bad = audit_case_custody(&q.db, &options).unwrap();
    assert_eq!(bad.status, Status::AnomaliesFound);
    assert!(bad.truncated && bad.incomplete_truncated && !bad.unchecked.is_empty());
    assert_eq!((bad.scan_limits.as_slice(), bad.incomplete.len()), ([ScanLimit::RowLimit].as_slice(), 1));
    assert_eq!(bad.findings[0].reason, Reason::EventIdentityMismatch);
    round(&bad);
    round(&clean);
}

#[test]
fn a_custody_report_that_contradicts_itself_is_neither_written_nor_read() {
    let lab = Lab::new();
    let out = lab.path("out/custody.json");
    let good = lab.custody();
    write_custody_audit_snapshot_atomic(&out, &good, &[]).unwrap();
    let before = fs::read(&out).unwrap();
    let mut wrong = good.clone();
    wrong.counts.total_anomalies = 1;
    assert_eq!(code(write_custody_audit_snapshot_atomic(&out, &wrong, &[])), "custody_report_inconsistent");
    assert_eq!((fs::read(&out).unwrap(), lab.out()), (before.clone(), vec!["custody.json".to_owned()]));

    put(&out, wrong.to_canonical_json().unwrap().as_bytes(), 0o600);
    assert_eq!(code(read_custody_audit_snapshot_bounded(&out)), "custody_report_inconsistent");
    put(&out, &[before.as_slice(), b"\n"].concat(), 0o600);
    assert_eq!(code(read_custody_audit_snapshot_bounded(&out)), "custody_report_not_canonical");
    let file = fs::File::create(&out).unwrap();
    let max = custody_audit::MAX_REPORT_BYTES as u64;
    for (size, want) in [(max, "custody_report_malformed"), (max + 1, "file_too_large")] {
        file.set_len(size).unwrap();
        assert_eq!(code(read_custody_audit_snapshot_bounded(&out)), want);
    }
}

// ---- paths, directories and files, for both reports alike ----

/// What every writer and every reader says of `path`.
fn refused(lab: &Lab, path: &Path, forbidden: &[&Path]) -> [&'static str; 3] {
    let (retrospective, custody) = (lab.retrospective(&[1, 2]), lab.custody());
    let reader = lab.reader();
    let conn = crate::CaseSource::conn(&reader);
    [
        code(write_retrospective_snapshot_atomic(path, &retrospective, forbidden)),
        code(write_custody_audit_snapshot_atomic(path, &custody, forbidden)),
        code(export_retrospective_from_store(conn, &req(&[1, 2]), path, forbidden)),
    ]
}

fn unread(path: &Path) -> [&'static str; 2] {
    [code(read_retrospective_snapshot_bytes_bounded(path)), code(read_custody_audit_snapshot_bounded(path))]
}

/// A valid file of each report, one for each reader.
fn both(lab: &Lab, dir: &Path) -> [PathBuf; 2] {
    let paths = [dir.join("related.json"), dir.join("custody.json")];
    write_retrospective_snapshot_atomic(&paths[0], &lab.retrospective(&[1, 2]), &[]).unwrap();
    write_custody_audit_snapshot_atomic(&paths[1], &lab.custody(), &[]).unwrap();
    paths
}

#[test]
fn only_an_absolute_path_without_dots_is_used() {
    let lab = Lab::linked();
    let up = lab.path("out/../out/new.json");
    for path in
        [Path::new("new.json"), Path::new("./new.json"), Path::new(""), Path::new("/"), &up, &lab.path("out/..")]
    {
        assert_eq!(refused(&lab, path, &[]), ["snapshot_path"; 3], "{path:?}");
        assert_eq!(unread(path), ["snapshot_path"; 2], "{path:?}");
    }
    assert_eq!(lab.out(), Vec::<String>::new());
}

#[test]
fn only_a_private_directory_of_its_own_is_used() {
    let lab = Lab::linked();
    let dir = lab.path("out");
    let files = both(&lab, &dir);
    let bytes = files.clone().map(|p| fs::read(p).unwrap());
    for bits in [0o755, 0o750, 0o710, 0o701, 0o770] {
        chmod(&dir, bits);
        for file in &files {
            assert_eq!(refused(&lab, file, &[]), ["directory_permissions"; 3], "{bits:o}");
            assert_eq!(unread(file), ["directory_permissions"; 2], "{bits:o}");
        }
    }
    chmod(&dir, 0o700);
    symlink(&dir, lab.path("link")).unwrap();
    for path in ["link/related.json", "link//related.json", "link/./related.json"] {
        let path = lab.path(path);
        assert_eq!(refused(&lab, &path, &[]), ["symbolic_path_refused"; 3], "{path:?}");
        assert_eq!(unread(&path), ["symbolic_path_refused"; 2], "{path:?}");
    }
    let missing = lab.path("none/related.json");
    assert_eq!((refused(&lab, &missing, &[]), unread(&missing)), (["db_missing"; 3], ["db_missing"; 2]));
    let file = lab.path("out/related.json/below.json");
    assert_eq!(refused(&lab, &file, &[]), ["directory_permissions"; 3]);
    assert!(!lab.path("none").exists(), "no directory is made");
    assert_eq!(files.clone().map(|p| fs::read(p).unwrap()), bytes, "nothing was replaced");
    assert_eq!(lab.out(), ["custody.json", "related.json"]);
    read_retrospective_snapshot_bytes_bounded(&files[0]).unwrap();
    read_custody_audit_snapshot_bounded(&files[1]).unwrap();
}

#[test]
fn only_an_owner_only_regular_file_is_replaced_or_read() {
    let lab = Lab::linked();
    let [related, custody] = both(&lab, &lab.path("out"));
    for bits in [0o644, 0o640, 0o604, 0o660, 0o4600] {
        for file in [&related, &custody] {
            chmod(file, bits);
            assert_eq!(refused(&lab, file, &[]), ["file_permissions"; 3], "{bits:o}");
            assert_eq!(unread(file), ["file_permissions"; 2], "{bits:o}");
            chmod(file, 0o600);
        }
    }
    // A link to a file that is fine in itself, with and without the `/` that would look through it.
    let link = lab.path("out/link.json");
    symlink(&related, &link).unwrap();
    let dangling = lab.path("out/dangling.json");
    symlink(lab.path("out/nothing"), &dangling).unwrap();
    for path in [link, lab.path("out/link.json/"), dangling] {
        assert_eq!(refused(&lab, &path, &[]), ["symbolic_path_refused"; 3], "{path:?}");
        assert_eq!(unread(&path), ["symbolic_path_refused"; 2], "{path:?}");
    }
    let dir = lab.mkdir("out/dir.json", 0o700);
    assert_eq!((refused(&lab, &dir, &[]), unread(&dir)), (["not_regular_file"; 3], ["not_regular_file"; 2]));
    let second = lab.path("out/second.json");
    fs::hard_link(&custody, &second).unwrap();
    assert_eq!((refused(&lab, &second, &[]), unread(&second)), (["file_hard_linked"; 3], ["file_hard_linked"; 2]));
    assert_eq!(unread(&lab.path("out/absent.json")), ["db_missing"; 2]);
    let names = ["custody.json", "dangling.json", "dir.json", "link.json", "related.json", "second.json"];
    assert_eq!(lab.out(), names, "no temporary is left");
    assert!(!lab.path("out/nothing").exists(), "no link was followed");
}

#[test]
fn a_snapshot_stays_out_of_the_directories_it_is_told_to() {
    let lab = Lab::linked();
    let store = lab.state();
    let (parts, out) = (lab.mkdir("parts", 0o700), lab.path("out"));
    let deep = lab.mkdir("parts/deep", 0o700);
    let root = lab.root.path().to_owned();
    symlink(&parts, lab.path("alias")).unwrap();
    let dotted = lab.path("out/../parts");
    // However the directory or the output is spelled.
    for forbidden in [&parts, &lab.path("alias"), &dotted, &lab.path("parts/"), &root] {
        for output in [parts.join("new.json"), deep.join("new.json"), lab.path("alias/deep/new.json")] {
            assert_eq!(
                refused(&lab, &output, &[&out, forbidden]),
                ["snapshot_in_forbidden_directory"; 3],
                "{forbidden:?} {output:?}"
            );
        }
    }
    let state = lab.path("state");
    assert_eq!(refused(&lab, &state.join("queue.sqlite"), &[&state]), ["snapshot_in_forbidden_directory"; 3]);
    // A directory that cannot be checked is not taken for one that is not there.
    let (absent, db) = (lab.path("absent"), state.join("queue.sqlite"));
    for forbidden in [absent.as_path(), &db, Path::new("."), Path::new("")] {
        assert_eq!(
            refused(&lab, &out.join("new.json"), &[&parts, forbidden]),
            ["snapshot_forbidden_directory_unchecked"; 3],
            "{forbidden:?}"
        );
    }
    assert_eq!((lab.out(), lab.state()), (vec![], store));
    assert_eq!(fs::read_dir(&deep).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&parts).unwrap().count(), 1);
    // A neighbour whose name only starts the same is another directory.
    lab.mkdir("parts-2", 0o700);
    let near = lab.path("parts-2/new.json");
    write_custody_audit_snapshot_atomic(&near, &lab.custody(), &[&parts, &out]).unwrap();
    read_custody_audit_snapshot_bounded(&near).unwrap();
}
