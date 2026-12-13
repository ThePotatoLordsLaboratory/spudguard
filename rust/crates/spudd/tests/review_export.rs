//! `spudd export-review-cases`: real cases of a live state written as an unlabelled evaluation
//! set, read without changing the state directory. All data here is made up.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions},
    review_export::{ExportOptions, ExportReport, export_review_cases},
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_800_000_500;
const RULES: [&str; 3] = ["900101", "900102", "900103"];
const MACHINES: [&str; 2] = ["901", "902"];

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

struct Setup {
    dir: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
    out_dir: PathBuf,
}

/// Four alerts for each rule on each machine: 24 cases.
fn setup() -> Setup {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let source = dir.path().join("alerts.json");
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let out_dir = dir.path().join("exports");
    fs::create_dir(&out_dir).unwrap();
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut file = fs::OpenOptions::new().create(true).append(true).open(&source).unwrap();
    let mut n = 0u64;
    for rule in RULES {
        for machine in MACHINES {
            for _ in 0..4 {
                n += 1;
                let line = format!(
                    r#"{{"timestamp": {}, "agent": {{"id": "{machine}", "name": "test-guest-{machine}"}}, "rule": {{"id": "{rule}", "level": 10, "description": "made-up rule {rule}", "groups": []}}, "decoder": {{"name": "export-fixture"}}, "full_log": "Made-up line number {n} from 192.0.2.{n}.", "location": "fixture"}}"#,
                    1_800_000_000 + n
                );
                file.write_all(line.as_bytes()).unwrap();
                file.write_all(b"\n").unwrap();
            }
        }
    }
    file.sync_all().unwrap();
    Setup { dir, source, state, out_dir }
}

fn open(s: &Setup) -> Live<'static> {
    let options = LiveOptions {
        source: s.source.clone(),
        review: None,
        publication: Default::default(),
        state: s.state.clone(),
        start: Start::Beginning,
        hot_seconds: 21_600,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: 3,
        pressure: None,
    };
    Live::open(options, &SITE, SITE.collector_id(), at(0)).unwrap()
}

/// A live state holding the 24 cases, its manager still running.
fn running() -> (Setup, Live<'static>) {
    let s = setup();
    let mut live = open(&s);
    for _ in 0..10 {
        live.poll(at(0)).unwrap();
    }
    (s, live)
}

fn options(max: u32, per_rule: u32, per_machine: u32) -> ExportOptions {
    ExportOptions { max, days: 14, per_rule, per_machine, per_shape: 3, now: T0 + 100, evidence_version: None }
}

fn export(s: &Setup, name: &str, options: &ExportOptions) -> (ExportReport, serde_json::Value) {
    let out = s.out_dir.join(name);
    let report = export_review_cases(&s.state, &SITE, &out, options).unwrap();
    let file: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    (report, file)
}

fn cases(file: &serde_json::Value) -> &Vec<serde_json::Value> {
    file["cases"].as_array().unwrap()
}

/// Names, modes and contents of everything under `root`.
fn tree(root: &Path) -> BTreeMap<String, (u32, Vec<u8>)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(here) = stack.pop() {
        for entry in fs::read_dir(&here).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let key = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            if meta.is_dir() {
                out.insert(key, (meta.mode(), Vec::new()));
                stack.push(path);
            } else {
                out.insert(key, (meta.mode(), fs::read(&path).unwrap()));
            }
        }
    }
    out
}

fn digest(root: &Path) -> String {
    let mut all = Vec::new();
    for (name, (mode, bytes)) in tree(root) {
        all.extend_from_slice(format!("{name}\0{mode:o}\0{}\0", bytes.len()).as_bytes());
        all.extend_from_slice(&bytes);
    }
    spud_proto::digest::sha256_hex(&all).as_str().to_owned()
}

/// Add closing-ledger rows as the manager writes them (made-up facts).
fn ledger_rows(state: &Path, rows: &[(&str, &str, &str, &str)]) {
    let conn = spud_store::rusqlite::Connection::open(state.join(spudd::closing::LEDGER_FILE)).unwrap();
    for (case_id, class, outcome, rule) in rows {
        conn.execute(
            "INSERT INTO auto_outcomes(case_id,class,outcome,ending,decided_at,day,rule_id,rule_level,severity,asset_id,\
             address_key,verdict_ids,models,evidence_digest,facts,facts_sha256) \
             VALUES(?1,?2,?3,'clean',?4,?5,?6,10,'high','901','none','[]','[]',?7,'{}',?7)",
            spud_store::rusqlite::params![
                case_id,
                class,
                outcome,
                T0 + 50,
                (T0 + 50) / 86_400,
                rule.parse::<i64>().unwrap(),
                "0".repeat(64)
            ],
        )
        .unwrap();
    }
}

#[test]
fn no_rule_and_no_machine_fills_the_set_and_the_choice_is_the_same_each_time() {
    let (s, live) = running();
    live.close(at(1)).unwrap();
    let (report, file) = export(&s, "by-rule.json", &options(100, 3, 100));
    assert_eq!(report.candidates, 24, "{report:?}");
    assert_eq!(report.selected, 9, "three per rule: {report:?}");
    assert_eq!(report.held_by_rule, 15);
    let mut per_rule: BTreeMap<String, u32> = BTreeMap::new();
    for case in cases(&file) {
        *per_rule.entry(case["known"]["rule_code"].as_str().unwrap().to_owned()).or_default() += 1;
    }
    assert_eq!(per_rule.values().copied().collect::<Vec<_>>(), [3, 3, 3], "{per_rule:?}");

    let (report, file) = export(&s, "by-machine.json", &options(100, 100, 5));
    assert_eq!(report.selected, 10, "five per machine: {report:?}");
    assert_eq!(report.held_by_machine, 14);
    let mut per_machine: BTreeMap<String, u32> = BTreeMap::new();
    for case in cases(&file) {
        *per_machine.entry(case["known"]["machine"].as_str().unwrap().to_owned()).or_default() += 1;
    }
    assert_eq!(per_machine, BTreeMap::from([("901".to_owned(), 5), ("902".to_owned(), 5)]));

    // At most `max`, and the same stores and options give the same file, byte for byte.
    let (report, _) = export(&s, "small-a.json", &options(4, 8, 60));
    assert_eq!(report.selected, 4);
    export(&s, "small-b.json", &options(4, 8, 60));
    assert_eq!(fs::read(s.out_dir.join("small-a.json")).unwrap(), fs::read(s.out_dir.join("small-b.json")).unwrap());
}

#[test]
fn the_file_has_its_shape_mode_and_the_terminal_line_holds_no_lab_data() {
    let (s, live) = running();
    live.close(at(1)).unwrap();
    let (report, file) = export(&s, "export.json", &options(5, 8, 60));
    let out = s.out_dir.join("export.json");
    assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(file["schema"], "spudguard.review-cases-export.v1");
    assert_eq!(keys(&file), ["cases", "counts", "options", "schema"]);
    assert_eq!(keys(&file["options"]), ["days", "evidence_version", "max", "now", "per_machine", "per_rule", "since"]);
    assert_eq!(file["counts"]["selected"], 5);
    let mut ids = std::collections::BTreeSet::new();
    for case in cases(&file) {
        // No ledger row names these cases: they are open, left to a person by the rules.
        assert_eq!(keys(case), ["evidence", "id", "known", "rules_only", "seed"]);
        assert_eq!(case["rules_only"], "needs_review");
        assert_eq!(case["known"]["ending"], "open");
        assert_eq!(case["known"]["stored"], "hot");
        assert_eq!(case["known"]["repeats"], 1);
        assert!(ids.insert(case["id"].as_str().unwrap().to_owned()), "ids are unique");
        assert_eq!(case["id"].as_str().unwrap(), spudd::review_export::export_id(case["seed"].as_str().unwrap()));
        // The evidence holds the seed, as the evaluation set's loader requires.
        let events = case["evidence"]["events"].as_array().unwrap();
        assert!(events.iter().any(|e| e["event_id"] == case["seed"]));
    }
    let line = report.line();
    eprintln!("{line}");
    for private in ["test-guest", "192.0.2", "made-up", "901", "evt-", "full_log"] {
        assert!(!line.contains(private), "{line}");
    }
    // An existing file is refused and left as it was.
    let before = fs::read(&out).unwrap();
    let error = export_review_cases(&s.state, &SITE, &out, &options(5, 8, 60)).unwrap_err();
    assert_eq!(error.code(), "export_out_exists");
    assert_eq!(fs::read(&out).unwrap(), before);
    // So is a file inside the state directory.
    let inside = s.state.join("export.json");
    assert_eq!(export_review_cases(&s.state, &SITE, &inside, &options(5, 8, 60)).unwrap_err().code(), "export_out_in_state");
    assert!(!inside.exists());
}

#[test]
fn the_evidence_is_what_live_review_builds_for_the_same_event() {
    // The manager is still running while the export reads.
    let (s, live) = running();
    let (report, file) = export(&s, "export.json", &options(30, 8, 60));
    assert_eq!(report.selected, 24, "{report:?}");
    for case in cases(&file) {
        let seed = case["seed"].as_str().unwrap();
        let event = live.manager().case(seed).unwrap().event.as_object().cloned().unwrap();
        // The site asks for version 1: the reviewer is shown the projected evidence as it is.
        let evidence = spud_ai::projector::evidence_for(&event, SITE.enrollment()).unwrap();
        let expected: serde_json::Value = serde_json::from_slice(&spud_proto::canonical::to_vec(evidence.data())).unwrap();
        assert_eq!(case["evidence"], expected, "{seed}");
    }
    assert_eq!(file["options"]["evidence_version"], 1);
    live.close(at(1)).unwrap();
}

#[test]
fn a_closed_case_carries_its_ending_and_a_seed_no_longer_stored_is_skipped_and_counted() {
    let (s, live) = running();
    let listed = live.manager().cases(100).unwrap();
    let ids: Vec<String> = listed["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.get("event_id").unwrap().as_str().unwrap().to_owned())
        .collect();
    live.close(at(1)).unwrap();
    let gone = format!("evt-{}", "fe".repeat(32));
    let closed = ids[0].clone();
    ledger_rows(&s.state, &[(&closed, "site_binding", "would_close", RULES[0]), (&gone, "repeat_of_closed", "closed", RULES[1])]);
    let (report, file) = export(&s, "export.json", &options(100, 100, 100));
    assert_eq!(report.candidates, 25, "{report:?}");
    assert_eq!(report.selected, 24);
    assert_eq!(report.skipped.get("seed_not_stored"), Some(&1));
    assert_eq!((report.open, report.closed), (23, 1));
    assert_eq!(file["counts"]["skipped"]["seed_not_stored"], 1);
    let case = cases(&file).iter().find(|c| c["seed"] == closed.as_str()).unwrap();
    assert_eq!(case["rules_only"], "expected_activity");
    assert_eq!(case["known"]["ending"], "would_close");
    assert_eq!(case["known"]["closing_class"], "site_binding");
    // Open and closed cases are taken in turn, newest first: open, the newer closed case (its
    // seed gone, skipped), open, then this one.
    assert_eq!(cases(&file)[2]["seed"], closed.as_str());
    assert!(cases(&file).iter().all(|c| c["seed"] != gone.as_str()));
}

#[test]
fn nothing_in_the_state_directory_changes() {
    let (s, live) = running();
    live.close(at(1)).unwrap();
    ledger_rows(&s.state, &[(&format!("evt-{}", "fd".repeat(32)), "site_binding", "closed", RULES[2])]);
    let before = digest(&s.state);
    let names_before: Vec<String> = tree(&s.state).into_keys().collect();
    export(&s, "export.json", &options(100, 8, 60));
    assert!(export_review_cases(&s.state, &SITE, &s.out_dir.join("export.json"), &options(100, 8, 60)).is_err());
    assert_eq!(tree(&s.state).into_keys().collect::<Vec<_>>(), names_before);
    assert_eq!(digest(&s.state), before);
    let _ = &s.dir;
}

#[test]
fn bad_options_are_refused_before_anything_is_read() {
    let s = setup();
    let out = s.out_dir.join("export.json");
    for (options, code) in [
        (ExportOptions { max: 0, ..options(1, 1, 1) }, "export_max_invalid"),
        (ExportOptions { days: 36, ..options(1, 1, 1) }, "export_days_invalid"),
        (ExportOptions { per_rule: 0, ..options(1, 1, 1) }, "export_share_invalid"),
    ] {
        assert_eq!(export_review_cases(&s.state, &SITE, &out, &options).unwrap_err().code(), code);
    }
    assert!(!out.exists());
}
