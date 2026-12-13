//! `backup-posture-refresh` and `case-retrospective-refresh` at the real entry point, run again
//! and again as a timer would: exit codes, the longest command line, and the files. The rest is
//! tested beside the code.
#![forbid(unsafe_code)]
use serde_json::{Value, json};
use spud_proto::digest::sha256_hex;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../src/operator_check/tests/linked_queue.rs"]
mod linked_queue;
use linked_queue::{case, queue};

struct Lab(tempfile::TempDir);
impl Lab {
    /// Private directories, `in` and `out`.
    fn new() -> Self {
        let lab = Self(tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap());
        for name in ["in", "out"] {
            fs::create_dir(lab.at(name)).unwrap();
            fs::set_permissions(lab.at(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
        lab
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
}
/// The names in a directory, and the digests of their bytes.
fn digests(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut all: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| (p.clone(), sha256_hex(&fs::read(&p).unwrap()).to_string()))
        .collect();
    all.sort();
    all
}
fn run(args: &[String]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_spudctl")).env_clear().args(args).output().unwrap();
    assert_eq!(String::from_utf8(out.stderr).unwrap(), "");
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}
/// Run it with `--json`: the exit code and the summary, which names the bytes of the snapshot.
fn refresh(args: &[String], snapshot: &Path) -> (i32, Value, Vec<u8>) {
    let (code, out) = run(&[args, &["--json".to_owned()]].concat());
    let v: Value = serde_json::from_str(&out).unwrap();
    let m = fs::symlink_metadata(snapshot).unwrap();
    assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
    let bytes = fs::read(snapshot).unwrap();
    assert_eq!(
        (v["status"].as_str(), v["snapshot_sha256"].as_str()),
        (Some("refreshed"), Some(sha256_hex(&bytes).as_str()))
    );
    (code, v, bytes)
}
fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|w| (*w).to_owned()).collect()
}

/// `recovery-check`, at its longest: `--scenario` fits the command line, and without it the
/// answer says nothing about scenarios.
#[test]
fn a_recovery_is_checked_against_its_scenario() {
    let lab = Lab::new();
    let plan: Value = serde_json::from_slice(include_bytes!("../src/operator_check/example-proposal.json")).unwrap();
    let input = lab.at("in").join("recovery.json");
    let record = json!({
        "schema": "spudguard.recovery-input.v1", "case_id": plan["case_ids"][0], "proposal": plan,
        "incident_classes": ["host_quarantine"], "contained_since": plan["created_at"],
        "containment": {"state": "contained"}, "fix_applied": null, "service_health": null, "baseline": null,
        "sensor_ack": null, "blocking_tasks": null, "credentials": {},
    });
    fs::write(&input, record.to_string()).unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
    let command = |more: &[&str]| run(&words(&[&["recovery-check", "--input", input.to_str().unwrap()], more].concat()));

    let (code, plain) = command(&[]);
    assert_eq!(code, 3, "{plain}");
    assert!(plain.contains("CONTAINMENT ACTIVE") && !plain.contains("Scenario:"), "{plain}");
    for scenario in ["auto", "service_or_cron_persistence"] {
        let (code, text) = command(&["--scenario", scenario]);
        assert_eq!(code, 3, "{text}");
        assert!(text.contains("Scenario: service_or_cron_persistence\n  OPEN backup_independently_verified: "), "{text}");
    }
    let snapshot = lab.at("out").join("recovery.json");
    let (code, json) =
        command(&["--scenario", "auto", "--json", "--output-snapshot", snapshot.to_str().unwrap()]);
    assert_eq!(code, 3, "{json}");
    // The snapshot is the answer, but for what is said of the scenario.
    let mut answer: Value = serde_json::from_str(&json).unwrap();
    let mut take = |key: &str| answer.as_object_mut().unwrap().remove(key).unwrap();
    assert_eq!((take("scenario"), take("scenarios")), (json!("auto"), json!(["service_or_cron_persistence"])));
    let checks = take("scenario_checks");
    assert_eq!(
        checks[0],
        json!({"check":"backup_independently_verified","state":"unknown","problem":"receipt_missing"})
    );
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&snapshot).unwrap()).unwrap(), answer);
    let (_, plain) = command(&["--json"]);
    let plain: Value = serde_json::from_str(&plain).unwrap();
    assert!(["scenario", "scenarios", "scenario_checks"].iter().all(|key| plain.get(key).is_none()));
    let (code, text) = command(&["--scenario", "no_such_scenario"]);
    assert!(code == 2 && text.contains("REFUSED: recovery_scenario_unknown"), "{text}");
}

#[test]
fn the_backup_posture_is_refreshed_again_and_again() {
    let lab = Lab::new();
    let (evidence, snapshot) = (lab.at("in"), lab.at("out").join("posture.json"));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let put = |at: u64| {
        let (vault, archive) = ("a".repeat(64), "b".repeat(64));
        let v = json!({"schema":"spudguard.backup-evidence.v1","targets":[{
            "target":"c".repeat(64),
            "vaults":[{"vault":vault,"writable_by_target":"no","shares_root_key":"no","distinct_custody":"yes"}],
            "points":[{"vault":vault,"archive":archive,"outcome":"passed","written_at":at,"hold":"none",
                "verification":{"archive":archive,"independent":"yes","outcome":"passed","at":at},
                "restore":{"archive":archive,"disposable":"yes","integrity":"passed","application":"passed","at":at}}]
        }]});
        let parsed = spud_backup::posture::BackupEvidence::parse(v.to_string().as_bytes()).unwrap();
        let bytes = spud_proto::canonical(&parsed).unwrap();
        spud_store::fs::write_private_file_atomic(&evidence.join("job.json"), bytes.as_bytes()).unwrap();
    };
    put(now - 60);
    let before = digests(&evidence);
    let command = |output: &Path| {
        let mut a = words(&["backup-posture-refresh", "--evidence-dir", evidence.to_str().unwrap()]);
        a.extend(words(&["--max-backup-age-secs", "3600", "--max-verify-age-secs", "3600"]));
        a.extend(words(&["--max-restore-age-secs", "3600", "--output", output.to_str().unwrap()]));
        a
    };
    let args = command(&snapshot);
    for _ in 0..2 {
        let (code, v, bytes) = refresh(&args, &snapshot);
        assert!(spud_backup::posture::BackupPosture::parse(&bytes).is_ok());
        // This host may or may not have the time-sync marker.
        let trusted = v["clock_qualified"].as_bool().unwrap();
        assert_eq!((code, v["result"].as_str()), if trusted { (0, Some("proven")) } else { (3, Some("not_proven")) });
    }
    // The longest command line it takes.
    let (code, v, _) = refresh(&[args.as_slice(), &words(&["--untrusted-clock"])].concat(), &snapshot);
    assert_eq!((code, &v["clock_qualified"]), (3, &json!(false)));
    assert_eq!(digests(&evidence), before);

    // Old evidence replaces the good answer: 4, or 3 where the host has no trusted clock.
    put(now - 7200);
    let inode = fs::metadata(&snapshot).unwrap().ino();
    let (code, v, bytes) = refresh(&args, &snapshot);
    assert_eq!(code, if v["clock_qualified"] == true { 4 } else { 3 }, "{v}");
    assert_ne!(fs::metadata(&snapshot).unwrap().ino(), inode);

    // What is refused leaves the last answer where it was.
    symlink(&snapshot, lab.at("out").join("link.json")).unwrap();
    for (output, reason) in [
        (evidence.join("posture.json"), "posture_output_is_evidence"),
        (lab.at("out").join("link.json"), "symbolic_path_refused"),
    ] {
        let (code, out) = run(&command(&output));
        assert!(code == 2 && out.contains(&format!("REFUSED: {reason}\n")), "{out}");
    }
    fs::set_permissions(lab.at("out"), fs::Permissions::from_mode(0o750)).unwrap();
    let (code, out) = run(&args);
    assert!(code == 2 && out.contains("REFUSED: directory_permissions\n"), "{out}");
    assert_eq!(fs::read(&snapshot).unwrap(), bytes);
    assert_eq!(fs::read_dir(lab.at("out")).unwrap().count(), 2);
}

#[test]
fn the_related_cases_are_refreshed_again_and_again() {
    let lab = Lab::new();
    let db = queue(&lab.at("in"));
    let snapshot = lab.at("out").join("related.json");
    let command = |output: &Path, cases: &[u32]| {
        let mut a = words(&["case-retrospective-refresh", "--cases-db", db.to_str().unwrap()]);
        a.extend(words(&["--window-secs", "600", "--output", output.to_str().unwrap()]));
        a.extend(cases.iter().flat_map(|n| ["--case".to_owned(), case(*n)]));
        a
    };
    let before = digests(&lab.at("in"));
    for _ in 0..2 {
        let (code, v, bytes) = refresh(&command(&snapshot, &[1, 2, 3]), &snapshot);
        assert_eq!((code, &v["result"], &v["links"]), (0, &json!("complete"), &json!(4)), "{v}");
        assert_eq!(spud_cases::snapshot::read_retrospective_snapshot_bytes_bounded(&snapshot).unwrap(), bytes);
    }
    // The longest command line it takes.
    let inode = fs::metadata(&snapshot).unwrap().ino();
    let (code, v, bytes) = refresh(&command(&snapshot, &(1..=16).collect::<Vec<u32>>()), &snapshot);
    assert_eq!((code, &v["result"], &v["cases_read"]), (3, &json!("incomplete"), &json!(4)), "{v}");
    assert_ne!(fs::metadata(&snapshot).unwrap().ino(), inode);
    // Not a byte of the store changed, and nothing appeared beside it.
    assert_eq!(digests(&lab.at("in")), before);

    symlink(&snapshot, lab.at("out").join("link.json")).unwrap();
    for (output, cases, reason) in [
        (lab.at("in").join("related.json"), &[1, 2][..], "snapshot_in_forbidden_directory"),
        (lab.at("out").join("link.json"), &[1, 2], "symbolic_path_refused"),
        (snapshot.clone(), &[1], "too_few_cases_selected"),
    ] {
        let (code, out) = run(&command(&output, cases));
        assert!(code == 2 && out.contains(&format!("REFUSED: {reason}\n")), "{out}");
    }
    assert_eq!(digests(&lab.at("in")), before);
    rusqlite::Connection::open(&db).unwrap().execute_batch("PRAGMA journal_mode=WAL").unwrap();
    let logged = digests(&lab.at("in"));
    let (code, out) = run(&command(&snapshot, &[1, 2]));
    assert!(code == 2 && out.contains("REFUSED: store_write_ahead_log\n"), "{out}");
    assert_eq!((digests(&lab.at("in")), fs::read(&snapshot).unwrap()), (logged, bytes));
}
