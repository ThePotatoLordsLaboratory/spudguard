//! `case-custody-audit`: real stores of made-up cases, in temporary directories.
use super::fixtures::{Stores, case_id, fingerprint, private_dir, private_file, sql};
use super::*;
use spud_cases::custody_audit::parse;

const VERB: &str = "case-custody-audit";

struct Lab {
    d: Dir,
    stores: Stores,
}
impl Lab {
    fn new() -> Self {
        let d = Dir::new();
        let stores = Stores::new(d.0.path());
        private_dir(d.at("records"));
        Self { d, stores }
    }
    fn record(&self, name: &str) -> PathBuf {
        self.d.at("records").join(name)
    }
    /// Both ways, with no store touched: not a byte, a time or a name.
    fn audit(&self, options: &[String]) -> (u8, Value, String) {
        let before = fingerprint(&self.stores.0);
        let (code, text) = run(VERB, options, &At(None));
        let json: Vec<String> = options.iter().cloned().chain(["--json".to_owned()]).collect();
        let (again, json) = run(VERB, &json, &At(None));
        assert_eq!(code, again);
        assert_eq!(fingerprint(&self.stores.0), before, "a store was touched");
        (code, serde_json::from_str(&json).unwrap(), text)
    }
    fn all(&self) -> (u8, Value, String) {
        self.audit(&self.stores.named())
    }
    fn with(&self, more: &[(&str, &Path)]) -> Vec<String> {
        let mut a = self.stores.named();
        a.extend(args(&[], more));
        a
    }
    fn refused(&self, options: &[String], reason: &str) -> String {
        let before = fingerprint(self.d.0.path());
        let (code, v, text) = self.audit(options);
        assert_eq!((code, &v["status"], &v["reason"]), (2, &json!("refused"), &json!(reason)), "{v}");
        assert!(text.contains(&format!("REFUSED: {reason}\n")) && text.contains("Nothing was signed"), "{text}");
        assert_eq!(fingerprint(self.d.0.path()), before, "{reason}: something changed");
        text
    }
}
fn only(flag: &str, path: &Path) -> Vec<String> {
    args(&[], &[(flag, path)])
}
fn reasons(v: &Value) -> Vec<&str> {
    v["findings"].as_array().unwrap().iter().map(|f| f["reason"].as_str().unwrap()).collect()
}

#[test]
fn intact_stores_are_zero_and_an_incomplete_case_is_shown_apart() {
    let lab = Lab::new();
    let (code, v, text) = lab.all();
    assert_eq!((code, v["status"].as_str()), (0, Some("no_anomalies_found")), "{v}");
    assert_eq!((&v["authority"], &v["read_only_verified"]), (&json!("none"), &json!(true)));
    assert_eq!((&v["unchecked"], &v["scan_limits"]), (&json!([]), &json!([])));
    assert!(text.starts_with("CASE CUSTODY: NO ANOMALY FOUND\n"), "{text}");
    for line in [
        "Store: queue | cases: 5 (3 in the queue, 1 archived, 1 sealed)\n",
        "Incomplete cases, preserved as they are. Not an anomaly: 1\n",
        &format!("  stored_incomplete case:{}\n", case_id("unfinished")),
        "Anomalies: 0\n",
        "  ok   digest_mismatches: 0\n",
        "  ok   segment_gaps: 0\n",
        "  ok   dangling_refs: 0\n",
        "  ok   counter_regressions: 0\n",
        "  ok   invalid_records: 0\n",
        "every store was opened read-only",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    assert!(!text.contains("BAD") && !text.contains("NOT CHECKED"), "{text}");
    // Incomplete cases alone never change the answer, however many there are.
    sql(&lab.stores.queue(), "UPDATE events SET result=NULL WHERE state='needs_review'");
    let (code, v, text) = lab.all();
    assert_eq!((code, &v["counts"]["incomplete_cases"], &v["counts"]["total_anomalies"]), (0, &json!(2), &json!(0)));
    assert!(text.contains(&format!("  review_record_missing case:{}\n", case_id("reviewed"))), "{text}");
}

#[test]
fn a_store_that_was_not_named_is_said_before_anything_else() {
    let lab = Lab::new();
    let says = [
        ("--archive-dir", "archive", "  archive: the cold archive. Name its directory with --archive-dir.\n"),
        ("--segments-dir", "segments", "  segments: the sealed segments. Name their directory with --segments-dir.\n"),
        ("--closing-db", "ledger", "  ledger: the closing ledger. Name it with --closing-db.\n"),
    ];
    let (code, v, text) = lab.audit(&only("--db", &lab.stores.queue()));
    assert_eq!((code, &v["unchecked"]), (0, &json!(["archive", "ledger", "segments"])));
    assert!(text.starts_with("CASE CUSTODY: NO ANOMALY FOUND IN WHAT WAS CHECKED\n"), "{text}");
    assert!(text.contains("WARNING: NOT CHECKED, which is neither good nor bad:\n"), "{text}");
    assert!(text.contains("references could not be followed"), "{text}");
    assert!(says.iter().all(|(_, _, line)| text.contains(line)), "{text}");
    for (flag, name, line) in says {
        let mut options = lab.stores.named();
        let at = options.iter().position(|o| o == flag).unwrap();
        options.drain(at..at + 2);
        let (code, v, text) = lab.audit(&options);
        assert_eq!((code, &v["unchecked"]), (0, &json!([name])));
        assert!(text.contains(line), "{text}");
        assert!(says.iter().all(|(other, _, l)| *other == flag || !text.contains(l)), "{text}");
    }
    // A cold archive on its own.
    let (code, v, text) = lab.audit(&only("--db", &lab.stores.archive()));
    assert_eq!((code, &v["store"]), (0, &json!("archive")));
    assert!(text.contains("  queue: the work queue.") && !text.contains("--baseline, so"), "{text}");
}

#[test]
fn every_class_of_anomaly_is_three_and_named() {
    let part = |s: &Stores| {
        let files = fs::read_dir(s.segments()).unwrap().map(|e| e.unwrap().path());
        files.into_iter().find(|p| p.file_stem().unwrap().len() == 64).unwrap()
    };
    type Tampering<'a> = (&'a str, &'a str, &'a dyn Fn(&Stores));
    let cases: [Tampering<'_>; 7] = [
        ("digest_mismatches", "body_digest_mismatch", &|s| {
            sql(&s.queue(), "UPDATE events SET body_digest='x' WHERE state='pending'")
        }),
        ("digest_mismatches", "record_digest_mismatch", &|s| sql(&s.archive(), "UPDATE events SET attempts=9")),
        ("segment_gaps", "segment_part_missing", &|s| fs::remove_file(part(s)).unwrap()),
        ("segment_gaps", "segment_catalog_missing", &|s| fs::remove_dir_all(s.segments()).unwrap()),
        ("dangling_refs", "archived_record_missing", &|s| sql(&s.archive(), "DELETE FROM events")),
        ("counter_regressions", "counter_behind_evidence", &|s| sql(&s.queue(), "UPDATE counters SET value=1")),
        ("invalid_records", "closing_ledger_invalid", &|s| sql(&s.closings(), "DELETE FROM schema_version")),
    ];
    for (count, reason, tamper) in cases {
        let lab = Lab::new();
        tamper(&lab.stores);
        let (code, v, text) = lab.all();
        assert_eq!((code, v["status"].as_str()), (3, Some("anomalies_found")), "{reason}: {v}");
        assert!(reasons(&v).contains(&reason), "{reason}: {v}");
        assert!(text.starts_with("CASE CUSTODY: ANOMALIES FOUND\n"), "{text}");
        let n = v["counts"][count].as_u64().unwrap();
        assert!(n > 0 && text.contains(&format!("  BAD  {count}: {n}\n")), "{count}: {text}");
        assert!(text.contains(&format!(": {reason} ")), "{reason}: {text}");
        // The incomplete case is still there, and still not one of them.
        assert!(text.contains("Not an anomaly: 1\n"), "{text}");
    }
}

#[test]
fn a_failure_counter_set_back_shows_only_against_an_earlier_report() {
    let lab = Lab::new();
    let earlier = lab.record("earlier.json");
    let (code, v, _) = {
        let (code, json) = run(VERB, &lab.with(&[("--output-snapshot", &earlier)]), &At(None));
        (code, fs::read_to_string(&earlier).unwrap(), json)
    };
    assert_eq!(code, 0);
    assert!(v.contains("\"notification.failed\":5"), "{v}");
    let against = lab.with(&[("--baseline", &earlier)]);
    let (code, _, text) = lab.audit(&against);
    assert!(code == 0 && !text.contains("no --baseline"), "{text}");

    sql(&lab.stores.queue(), "UPDATE notification_counters SET value=2");
    let (code, _, text) = lab.all();
    assert!(code == 0 && text.contains("WARNING: no --baseline"), "{text}");
    let (code, v, text) = lab.audit(&against);
    assert_eq!((code, reasons(&v)), (3, vec!["counter_fell"]));
    let line = "  counter_regression: counter_fell counter:notification.failed (at least 5 expected, 2 found)\n";
    assert!(text.contains(line) && text.contains("  BAD  counter_regressions: 1\n"), "{text}");

    // A baseline is an unedited report on the same kind of store, in a private file.
    let bytes = fs::read(&earlier).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    for (bad, reason) in [
        (b"{}".to_vec(), "custody_report_malformed"),
        ([bytes.as_slice(), b"\n"].concat(), "custody_report_not_canonical"),
        (text.replace("\"hot_cases\":3", "\"hot_cases\":4").into_bytes(), "custody_report_inconsistent"),
        (text.replace("{\"authority\":\"none\"", "{\"authority\":\"all\"").into_bytes(), "custody_report_malformed"),
        (vec![b' '; 256 * 1024 + 1], "file_too_large"),
    ] {
        let bad = private_file(lab.record("bad.json"), &bad);
        lab.refused(&lab.with(&[("--baseline", &bad)]), reason);
    }
    let (_, cold) = run(VERB, &args(&["--json"], &[("--db", &lab.stores.archive())]), &At(None));
    let cold = private_file(lab.record("cold.json"), cold.as_bytes());
    lab.refused(&lab.with(&[("--baseline", &cold)]), "custody_baseline_store");
    symlink(&earlier, lab.record("link.json")).unwrap();
    lab.refused(&lab.with(&[("--baseline", &lab.record("link.json"))]), "symbolic_path_refused");
    mode(&earlier, 0o644);
    lab.refused(&against, "file_permissions");
}

#[test]
fn a_snapshot_is_the_exact_report_owner_only_and_replaces_nothing() {
    for damaged in [false, true] {
        let lab = Lab::new();
        if damaged {
            sql(&lab.stores.archive(), "DELETE FROM events");
        }
        let out = lab.record("custody.json");
        let mut options = lab.with(&[("--output-snapshot", &out)]);
        options.push("--json".into());
        let (code, json) = run(VERB, &options, &At(None));
        assert_eq!(code, if damaged { 3 } else { 0 }, "{json}");
        let m = fs::symlink_metadata(&out).unwrap();
        assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
        let bytes = fs::read(&out).unwrap();
        assert_eq!(bytes, json.as_bytes());
        // What a reader of it does.
        let report = parse(&bytes).unwrap();
        assert_eq!(
            (report.schema.as_str(), report.to_canonical_json().unwrap()),
            ("spudguard.case-custody-audit.v1", json)
        );
        lab.refused(&lab.with(&[("--output-snapshot", &out)]), "snapshot_exists");
        assert_eq!(fs::read(&out).unwrap(), bytes);
    }
    let lab = Lab::new();
    fs::create_dir(lab.d.at("open")).unwrap();
    mode(&lab.d.at("open"), 0o755);
    symlink(lab.d.at("nowhere"), lab.d.at("link.json")).unwrap();
    for (path, reason) in [
        // Nothing SQLite or the segment store would take for its own.
        (lab.stores.0.join("queue.sqlite-journal"), "snapshot_in_store"),
        (lab.stores.0.join("archive.sqlite-wal"), "snapshot_in_store"),
        (lab.stores.0.join("closings.sqlite-shm"), "snapshot_in_store"),
        (lab.stores.segments().join("custody.json"), "snapshot_in_store"),
        (lab.stores.queue(), "snapshot_exists"),
        (lab.d.at("link.json"), "snapshot_exists"),
        (lab.d.at("open").join("s.json"), "directory_permissions"),
        (lab.d.at("absent").join("s.json"), "snapshot_directory"),
        (PathBuf::from("s.json"), "absolute_path_required"),
    ] {
        lab.refused(&lab.with(&[("--output-snapshot", &path)]), reason);
    }
}

#[test]
fn a_store_is_a_private_database_by_its_own_name_and_is_never_written() {
    let lab = Lab::new();
    let s = &lab.stores;
    let elsewhere = private_dir(lab.d.at("elsewhere"));
    let bytes = fs::read(s.queue()).unwrap();
    let copy = |name: &str, bytes: &[u8]| private_file(elsewhere.join(name), bytes);
    symlink(s.queue(), elsewhere.join("link.sqlite")).unwrap();
    symlink(&s.0, lab.d.at("dirlink")).unwrap();
    let readable = copy("readable.sqlite", &bytes);
    mode(&readable, 0o644);
    let other = copy("other.sqlite", b"");
    sql(&other, "CREATE TABLE x(y)");
    let logged = copy("logged.sqlite", &bytes);
    // A database left in write-ahead mode, whose log has gone.
    let mut header = bytes.clone();
    header[18..20].fill(2);
    fs::write(&logged, &header).unwrap();
    let public = private_dir(lab.d.at("public"));
    private_file(public.join("queue.sqlite"), &bytes);
    mode(&public, 0o755);
    for (path, reason) in [
        (elsewhere.join("absent.sqlite"), "input_missing"),
        (elsewhere.join("link.sqlite"), "symbolic_path_refused"),
        (lab.d.at("dirlink").join("queue.sqlite"), "symbolic_path_refused"),
        (s.0.clone(), "not_regular_file"),
        (readable, "file_permissions"),
        (public.join("queue.sqlite"), "directory_permissions"),
        (copy("text.sqlite", b"not a database, but long enough to be one"), "store_not_sqlite"),
        (copy("short.sqlite", b"x"), "store_not_sqlite"),
        (logged.clone(), "store_write_ahead_log"),
        (other, "custody_store_schema"),
        (s.segments().join("catalog.sqlite"), "custody_store_schema"),
        (PathBuf::from("queue.sqlite"), "absolute_path_required"),
        (s.0.join("../stores/queue.sqlite"), "invalid_db_path"),
    ] {
        lab.refused(&only("--db", &path), reason);
    }
    // The other databases are held to the same rules.
    let db = s.queue();
    for (flag, path, reason) in [
        ("--archive-dir", elsewhere.clone(), "input_missing"),
        ("--archive-dir", public.clone(), "directory_permissions"),
        ("--archive-dir", PathBuf::from("stores"), "absolute_path_required"),
        ("--closing-db", logged, "store_write_ahead_log"),
        ("--closing-db", elsewhere.join("link.sqlite"), "symbolic_path_refused"),
        ("--segments-dir", PathBuf::from("segments"), "absolute_path_required"),
    ] {
        lab.refused(&args(&[], &[("--db", &db), (flag, &path)]), reason);
    }
    // An archive has no archive of its own, and one file is not two stores.
    let cold = copy("cold.sqlite", &fs::read(s.archive()).unwrap());
    lab.refused(&args(&[], &[("--db", &cold), ("--archive-dir", &s.0)]), "custody_archive_store");
    lab.refused(&args(&[], &[("--db", &s.archive()), ("--archive-dir", &s.0)]), "open_database_inode");
    // A store somebody else is writing has no answer yet.
    let writer = rusqlite::Connection::open(&db).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let (code, out) = run(VERB, &only("--db", &db), &At(None));
    assert!(code == 2 && out.contains("REFUSED: database_busy\n") && out.contains("audit a copy"), "{out}");
}

#[test]
fn a_damaged_file_is_never_a_clean_result() {
    let lab = Lab::new();
    let queue = lab.stores.queue();
    let root: u32 = rusqlite::Connection::open(&queue)
        .unwrap()
        .query_row("SELECT rootpage FROM sqlite_schema WHERE name='events'", [], |r| r.get(0))
        .unwrap();
    let mut bytes = fs::read(&queue).unwrap();
    bytes[(root as usize - 1) * 4096..][..64].fill(0xee);
    fs::write(&queue, bytes).unwrap();
    let (code, v, text) = lab.all();
    assert_eq!((code, &v["scan_limits"]), (3, &json!(["store_damaged"])), "{v}");
    assert!(text.contains("WARNING: the audit stopped early: store_damaged\n"), "{text}");
    assert!(text.contains("store_damaged store:queue"), "{text}");
}

#[test]
fn the_options_are_strict() {
    let lab = Lab::new();
    let all = lab.stores.named();
    let without_db: Vec<String> = all[2..].to_vec();
    let mut bad = vec![without_db, vec!["--db".into()]];
    for at in (0..all.len()).step_by(2) {
        bad.push(all.iter().chain(&all[at..at + 2]).cloned().collect());
    }
    for extra in ["--apply", "--repair", "--input", "--max-findings"] {
        bad.push(all.iter().cloned().chain([extra.to_owned(), "1".to_owned()]).collect());
    }
    for options in bad {
        let (code, out) = run(VERB, &options, &At(None));
        assert!(code == 2 && out.contains("invalid_arguments"), "{options:?}: {out}");
    }
}
