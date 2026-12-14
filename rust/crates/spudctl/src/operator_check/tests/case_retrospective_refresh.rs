//! `case-retrospective-refresh`: a made-up work queue in temporary directories.
use super::fixtures::{fingerprint, private_dir, private_file, sql};
use super::linked_queue::{case, queue};
use super::*;
use spud_cases::snapshot::read_retrospective_snapshot_bytes_bounded;

const VERB: &str = "case-retrospective-refresh";

struct Lab {
    d: Dir,
    db: PathBuf,
}
impl Lab {
    fn new() -> Self {
        let d = Dir::new();
        let db = queue(&private_dir(d.at("state")));
        private_dir(d.at("out"));
        Self { d, db }
    }
    fn output(&self) -> PathBuf {
        self.d.at("out").join("related.json")
    }
    fn options(&self, cases: &[u32]) -> Vec<String> {
        let ids = cases.iter().flat_map(|n| ["--case".to_owned(), case(*n)]);
        args(&[], &[("--cases-db", &self.db), ("--output", &self.output())]).into_iter().chain(ids).collect()
    }
    /// Both ways: the exit code, the summary, the text and the report. No store is touched.
    fn refresh(&self, options: &[String]) -> (u8, Value, String, Value) {
        let before = fingerprint(&self.d.at("state"));
        let (code, text) = run(VERB, options, &At(None));
        let json: Vec<String> = options.iter().cloned().chain(["--json".to_owned()]).collect();
        let (again, json) = run(VERB, &json, &At(None));
        assert_eq!(code, again);
        assert_eq!(fingerprint(&self.d.at("state")), before, "the store was touched");
        assert_eq!(fs::read_dir(self.d.at("out")).unwrap().count(), 1, "something was left behind");
        let m = fs::symlink_metadata(self.output()).unwrap_or_else(|_| panic!("{text}"));
        assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
        let bytes = read_retrospective_snapshot_bytes_bounded(&self.output()).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap_or_else(|_| panic!("{json}"));
        assert_eq!((&v["status"], &v["execution"]), (&json!("refreshed"), &json!("none")));
        let digest = spud_proto::digest::sha256_hex(&bytes);
        assert_eq!(v["snapshot_sha256"], digest.as_str());
        assert!(text.contains(&format!("Snapshot replaced, sha256 {digest}\n")), "{text}");
        (code, v, text, serde_json::from_slice(&bytes).unwrap())
    }
    fn refused(&self, options: &[String], reason: &str) -> String {
        let before = fingerprint(self.d.0.path());
        let (code, text) = run(VERB, options, &At(None));
        assert!(code == 2 && text.contains(&format!("REFUSED: {reason}\n")), "{reason}: {text}");
        assert!(text.contains("Not refreshed") && text.contains("Nothing was signed"), "{text}");
        assert_eq!(fingerprint(self.d.0.path()), before, "{reason}: something changed");
        text
    }
    /// The good options, with one value changed.
    fn changed(&self, option: &str, to: &Path) -> Vec<String> {
        let mut options = self.options(&[1, 2]);
        let at = options.iter().position(|o| o == option).unwrap();
        options[at + 1] = to.to_str().unwrap().to_owned();
        options
    }
}
fn kinds(report: &Value) -> Vec<&str> {
    report["links"].as_array().unwrap().iter().map(|l| l["kind"].as_str().unwrap()).collect()
}

#[test]
fn cases_that_could_be_compared_in_full_are_zero() {
    let lab = Lab::new();
    let (code, v, text, report) = lab.refresh(&lab.options(&[2, 1, 3]));
    assert_eq!((code, &v["result"], &v["bounds_hit"]), (0, &json!("complete"), &json!({})), "{v}");
    assert_eq!((&v["cases_selected"], &v["cases_read"], &v["links"]), (&json!(3), &json!(3), &json!(4)));
    assert_eq!(kinds(&report), ["shared_source_ip", "shared_asset", "shared_rule_id", "overlapping_time_window"]);
    assert_eq!((&report["schema"], &report["incomplete"]), (&json!("spudguard.retrospective_links.v1"), &json!(false)));
    assert_eq!(report["selected_case_ids"], json!([case(1), case(2), case(3)]));
    assert!(
        text.starts_with("CASE RETROSPECTIVE REFRESHED: COMPLETE\nCases: 3 selected, 3 read | links: 4 |"),
        "{text}"
    );
    assert!(text.contains("holds no principal and no file digest"), "{text}");
    // Case 1 and 2 are a minute apart.
    for (window, links) in [("59", 3), ("60", 4), ("86400", 4)] {
        let mut options = lab.options(&[1, 2]);
        options.extend(["--window-secs".to_owned(), window.to_owned()]);
        let (code, v, _, report) = lab.refresh(&options);
        assert_eq!((code, kinds(&report).len()), (0, links), "{window}");
        assert_eq!(v["time_window_secs"].to_string(), window);
    }
}

#[test]
fn whatever_could_not_be_compared_is_three_and_named() {
    let lab = Lab::new();
    for (cases, read, reason) in [
        (&[1, 2, 9][..], 2, "missing_case"),
        (&[1, 2, 5], 2, "archived_evidence_unavailable"),
        // Only a Wazuh alert records its asset.
        (&[1, 4], 2, "indicators_unavailable"),
    ] {
        let (code, v, text, report) = lab.refresh(&lab.options(cases));
        assert_eq!((code, &v["result"], &v["cases_read"]), (3, &json!("incomplete"), &json!(read)), "{v}");
        assert_eq!((&v["bounds_hit"], &report["incomplete"]), (&json!({reason: 1}), &json!(true)));
        assert!(text.starts_with("CASE RETROSPECTIVE REFRESHED: INCOMPLETE\n"), "{text}");
        assert!(text.contains(&format!("  {reason}: 1\n")), "{text}");
    }
    sql(&lab.db, "UPDATE events SET body=replace(body,'high','low') WHERE state='needs_review'");
    let (code, v, ..) = lab.refresh(&lab.options(&[1, 2]));
    assert_eq!((code, &v["bounds_hit"]), (3, &json!({"evidence_unreadable": 2})));
}

#[test]
fn every_run_replaces_the_snapshot_and_a_refused_one_keeps_it() {
    let lab = Lab::new();
    lab.refresh(&lab.options(&[1, 2]));
    let first = (fs::read(lab.output()).unwrap(), fs::metadata(lab.output()).unwrap().ino());
    // Hold an open reader on the previous snapshot: proves atomic rename leaves readers intact
    // and prevents ext4 from reusing `first.1` across the two runs inside `lab.refresh`.
    let mut first_reader = fs::File::open(lab.output()).unwrap();
    let (_, _, _, report) = lab.refresh(&lab.options(&[1, 3]));
    let second = (fs::read(lab.output()).unwrap(), fs::metadata(lab.output()).unwrap().ino());
    assert!(first.0 != second.0 && first.1 != second.1);
    let mut pinned = Vec::new();
    std::io::Read::read_to_end(&mut first_reader, &mut pinned).unwrap();
    assert_eq!(pinned, first.0);
    drop(first_reader);
    assert_eq!(report["selected_case_ids"], json!([case(1), case(3)]));
    lab.refused(&lab.options(&[1]), "too_few_cases_selected");
    assert_eq!(fs::read(lab.output()).unwrap(), second.0);
}

#[test]
fn from_two_to_sixteen_cases() {
    let lab = Lab::new();
    for (cases, reason) in [
        (vec![], "no_cases_selected"),
        (vec![1], "too_few_cases_selected"),
        (vec![1, 1], "too_few_cases_selected"),
        ((1..=17).collect(), "too_many_cases_selected"),
    ] {
        lab.refused(&lab.options(&cases), reason);
    }
    let (code, v, ..) = lab.refresh(&lab.options(&(1..=16).collect::<Vec<u32>>()));
    assert_eq!((code, &v["cases_selected"], &v["cases_read"]), (3, &json!(16), &json!(4)));
    let mut options = lab.options(&[1, 2]);
    options.extend(["--case".to_owned(), "evt-1".to_owned()]);
    lab.refused(&options, "invalid_case_id");
}

#[test]
fn unsafe_places_are_refused_and_nothing_changes() {
    let lab = Lab::new();
    let (state, out) = (lab.d.at("state"), lab.d.at("out"));
    private_dir(state.join("below"));
    fs::create_dir(lab.d.at("open")).unwrap();
    mode(&lab.d.at("open"), 0o755);
    symlink(&out, lab.d.at("outlink")).unwrap();
    symlink(&lab.db, out.join("link.json")).unwrap();
    private_dir(out.join("dir.json"));
    mode(&private_file(out.join("wide.json"), b"{}"), 0o644);
    for (output, reason) in [
        (state.join("related.json"), "snapshot_in_forbidden_directory"),
        (state.join("below/related.json"), "snapshot_in_forbidden_directory"),
        (lab.db.clone(), "snapshot_in_forbidden_directory"),
        (lab.d.at("open").join("related.json"), "directory_permissions"),
        (lab.d.at("outlink").join("related.json"), "symbolic_path_refused"),
        (out.join("link.json"), "symbolic_path_refused"),
        (out.join("dir.json"), "not_regular_file"),
        (out.join("wide.json"), "file_permissions"),
        (out.join("../out/related.json"), "snapshot_path"),
        (lab.d.at("absent").join("related.json"), "snapshot_directory"),
        (PathBuf::from("related.json"), "absolute_path_required"),
    ] {
        lab.refused(&lab.changed("--output", &output), reason);
    }
}

#[test]
fn the_queue_is_a_private_database_without_a_write_ahead_log() {
    let lab = Lab::new();
    let elsewhere = private_dir(lab.d.at("elsewhere"));
    let bytes = fs::read(&lab.db).unwrap();
    let copy = |name: &str, bytes: &[u8]| private_file(elsewhere.join(name), bytes);
    symlink(&lab.db, elsewhere.join("link.sqlite")).unwrap();
    let wide = copy("wide.sqlite", &bytes);
    mode(&wide, 0o640);
    let other = copy("other.sqlite", b"");
    sql(&other, "CREATE TABLE x(y)");
    // In write-ahead mode, at rest and while somebody holds it open.
    let logged = copy("logged.sqlite", &bytes);
    sql(&logged, "PRAGMA journal_mode=WAL");
    let live = copy("live.sqlite", &bytes);
    let writer = rusqlite::Connection::open(&live).unwrap();
    writer.execute_batch("PRAGMA journal_mode=WAL; DELETE FROM archived_events").unwrap();
    let public = private_dir(lab.d.at("public"));
    private_file(public.join("queue.sqlite"), &bytes);
    mode(&public, 0o755);
    for (db, reason) in [
        (logged, "store_write_ahead_log"),
        (live, "store_write_ahead_log"),
        (elsewhere.join("absent.sqlite"), "input_missing"),
        (elsewhere.join("link.sqlite"), "symbolic_path_refused"),
        (elsewhere.clone(), "not_regular_file"),
        (wide, "file_permissions"),
        (public.join("queue.sqlite"), "directory_permissions"),
        (copy("text.sqlite", b"not a database, but long enough to be one"), "store_not_sqlite"),
        (other, "sqlite_error"),
        (PathBuf::from("queue.sqlite"), "absolute_path_required"),
    ] {
        lab.refused(&lab.changed("--cases-db", &db), reason);
    }
    let writer = rusqlite::Connection::open(&lab.db).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let (code, out) = run(VERB, &lab.options(&[1, 2]), &At(None));
    assert!(code == 2 && out.contains("REFUSED: database_busy\n") && !lab.output().exists(), "{out}");
}

#[test]
fn the_options_are_strict() {
    let lab = Lab::new();
    let all = lab.options(&[1, 2]);
    for at in [0, 2] {
        let mut missing = all.clone();
        missing.drain(at..at + 2);
        lab.refused(&missing, "invalid_arguments");
        let twice: Vec<String> = all.iter().chain(&all[at..at + 2]).cloned().collect();
        lab.refused(&twice, "invalid_arguments");
    }
    let with = |words: &[&str]| all.iter().cloned().chain(words.iter().map(|w| (*w).to_owned())).collect::<Vec<_>>();
    for extra in [&["--case"][..], &["--apply"], &["--db", "/x"], &["--link-kinds", "x"], &["--window-secs"], &["x"]] {
        lab.refused(&with(extra), "invalid_arguments");
    }
    // The value of another option is never taken for a case.
    lab.refused(&with(&["--window-secs", "--case"]), "invalid_time_window");
    for window in ["0", "86401", "-1", "+5", "1.5", "99999999999"] {
        lab.refused(&with(&["--window-secs", window]), "invalid_time_window");
    }
}
