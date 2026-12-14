//! `backup-posture-refresh`: made-up evidence in temporary directories.
use super::backup_posture::{DAY, ODD, OFFSITE, OWN, ages, evidence, failed, restored, target, verified, written};
use super::fixtures::{fingerprint, private_dir, private_file};
use super::*;
use spud_backup::posture::{BackupEvidence, BackupPosture};

const VERB: &str = "backup-posture-refresh";

struct Lab(Dir);
impl Lab {
    fn new() -> Self {
        let d = Dir::new();
        private_dir(d.at("evidence"));
        private_dir(d.at("out"));
        Self(d)
    }
    /// As the jobs write it: canonical.
    fn record(&self, name: &str, v: &Value) -> PathBuf {
        let parsed = BackupEvidence::parse(v.to_string().as_bytes()).unwrap();
        private_file(self.0.at("evidence").join(name), spud_proto::canonical(&parsed).unwrap().as_bytes())
    }
    fn output(&self) -> PathBuf {
        self.0.at("out").join("posture.json")
    }
    fn options(&self, output: &Path) -> Vec<String> {
        let evidence = self.0.at("evidence");
        let mut paths = vec![("--evidence-dir", evidence.as_path()), ("--output", output)];
        paths.extend(ages());
        args(&[], &paths)
    }
    /// Both ways: the exit code, the summary, the text and the snapshot. No evidence is touched.
    fn refresh(&self, more: &[&str], now: Option<i64>) -> (u8, Value, String, BackupPosture) {
        let before = fingerprint(&self.0.at("evidence"));
        let mut options = self.options(&self.output());
        options.extend(more.iter().map(|w| (*w).to_owned()));
        let (code, text) = run(VERB, &options, &At(now));
        options.push("--json".into());
        let (again, json) = run(VERB, &options, &At(now));
        assert_eq!(code, again);
        assert_eq!(fingerprint(&self.0.at("evidence")), before);
        assert_eq!(fs::read_dir(self.0.at("out")).unwrap().count(), 1, "something was left behind");
        let m = fs::symlink_metadata(self.output()).unwrap();
        assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
        let bytes = fs::read(self.output()).unwrap();
        let report = BackupPosture::parse(&bytes).unwrap();
        assert_eq!(report.to_canonical_json().unwrap().as_bytes(), bytes);
        let v: Value = serde_json::from_str(&json).unwrap_or_else(|_| panic!("{json}"));
        assert_eq!((&v["status"], &v["execution"]), (&json!("refreshed"), &json!("none")));
        let digest = spud_proto::digest::sha256_hex(&bytes);
        assert_eq!(v["snapshot_sha256"], digest.as_str());
        assert!(text.contains(&format!("Snapshot replaced, sha256 {digest}\n")), "{text}");
        assert_eq!(v["overall_state"], serde_json::to_value(report.overall_state()).unwrap());
        (code, v, text, report)
    }
    fn refused(&self, options: &[String], reason: &str) {
        let before = fingerprint(self.0.0.path());
        let (code, text) = run(VERB, options, &At(Some(NOW)));
        assert!(code == 2 && text.contains(&format!("REFUSED: {reason}\n")), "{reason}: {text}");
        assert!(text.contains("Not refreshed") && text.contains("Nothing was signed"), "{text}");
        let json: Vec<String> = options.iter().cloned().chain(["--json".to_owned()]).collect();
        let (code, json) = run(VERB, &json, &At(Some(NOW)));
        assert!(code == 2 && json.contains(&format!("\"reason\":\"{reason}\"")), "{json}");
        assert_eq!(fingerprint(self.0.0.path()), before, "{reason}: something changed");
    }
}

/// One target, with the vaults its points are in.
fn one(points: &[Value]) -> Value {
    evidence(&[target(1, &[OWN, OFFSITE, ODD], points)])
}

#[test]
fn zero_is_proven_four_is_stale_or_degraded_and_three_is_everything_else() {
    let old = 100 * DAY;
    let cases: [(u8, &str, Vec<Value>); 13] = [
        (0, "proven", vec![restored(OFFSITE, 10, 60)]),
        (0, "proven", vec![restored(OWN, 10, 60), restored(OFFSITE, 11, 120)]),
        // An independent copy that has aged, or that nobody has restored.
        (4, "degraded", vec![restored(OFFSITE, 10, old)]),
        (4, "degraded", vec![verified(OFFSITE, 10, 60)]),
        (4, "degraded", vec![written(OFFSITE, 11, 60), restored(OFFSITE, 10, DAY)]),
        (4, "degraded", vec![restored(OWN, 10, 60), restored(OFFSITE, 11, old)]),
        // No independent copy that was ever verified, however good the others are.
        (3, "not_proven", vec![restored(OWN, 10, 60)]),
        (3, "not_proven", vec![restored(ODD, 10, 60)]),
        (3, "not_proven", vec![restored(OWN, 10, 60), written(OFFSITE, 11, 60)]),
        (3, "not_proven", vec![written(OFFSITE, 10, 60)]),
        (3, "not_proven", vec![failed(OFFSITE, 60), restored(OFFSITE, 10, DAY)]),
        (3, "not_proven", vec![with(restored(OFFSITE, 10, 60), "/written_at", Value::Null)]),
        (3, "not_proven", vec![]),
    ];
    for (want, result, points) in cases {
        let lab = Lab::new();
        lab.record("one.json", &one(&points));
        let (code, v, text, _) = lab.refresh(&[], Some(NOW));
        assert_eq!((code, v["result"].as_str()), (want, Some(result)), "{v}");
        let headline = match want {
            0 => "RESTORE-PROVEN AND INDEPENDENT",
            4 => "STALE OR DEGRADED",
            _ => "NOT PROVEN, OR NOT INDEPENDENT",
        };
        assert!(text.starts_with(&format!("BACKUP POSTURE REFRESHED: {headline}\n")), "{text}");
        assert!(text.contains(&format!("  {result} {:064x} (latest ", 1)), "{text}");
    }
}

#[test]
fn the_worst_target_decides_and_three_is_worse_than_four() {
    let lab = Lab::new();
    for (n, points) in
        [(1, vec![restored(OFFSITE, 10, 60)]), (2, vec![verified(OFFSITE, 11, 60)]), (3, vec![restored(OWN, 12, 60)])]
    {
        lab.record(&format!("{n}.json"), &evidence(&[target(n, &[OWN, OFFSITE], &points)]));
    }
    let (code, v, _, report) = lab.refresh(&[], Some(NOW));
    let counts = (&v["targets"], &v["targets_not_proven"], &v["targets_degraded"]);
    assert_eq!((code, counts), (3, (&json!(3), &json!(1), &json!(1))), "{v}");
    assert_eq!(report.targets().len(), 3);
    fs::remove_file(lab.0.at("evidence").join("3.json")).unwrap();
    assert_eq!(lab.refresh(&[], Some(NOW)).0, 4);
    fs::remove_file(lab.0.at("evidence").join("2.json")).unwrap();
    assert_eq!(lab.refresh(&[], Some(NOW)).0, 0);
}

#[test]
fn every_run_replaces_the_snapshot_and_a_refused_one_keeps_it() {
    let lab = Lab::new();
    lab.record("one.json", &one(&[restored(OFFSITE, 10, 60)]));
    let (code, ..) = lab.refresh(&[], Some(NOW));
    assert_eq!(code, 0);
    let first = (fs::read(lab.output()).unwrap(), fs::metadata(lab.output()).unwrap().ino());
    // Hold an open reader on the previous snapshot: proves atomic rename leaves readers intact
    // and prevents ext4 from reusing `first.1` across the two runs inside `lab.refresh`.
    let mut first_reader = fs::File::open(lab.output()).unwrap();
    // The same evidence, later.
    let (code, v, ..) = lab.refresh(&[], Some(NOW + 100 * DAY));
    let second = (fs::read(lab.output()).unwrap(), fs::metadata(lab.output()).unwrap().ino());
    assert_eq!((code, &v["overall_state"]), (4, &json!("stale")));
    assert!(first.0 != second.0 && first.1 != second.1);
    let mut pinned = Vec::new();
    std::io::Read::read_to_end(&mut first_reader, &mut pinned).unwrap();
    assert_eq!(pinned, first.0);
    drop(first_reader);
    // One bad file, and the last answer stands.
    private_file(lab.0.at("evidence").join("two.json"), b"{}");
    let options = lab.options(&lab.output());
    let (code, _) = run(VERB, &options, &At(Some(NOW)));
    assert_eq!((code, fs::read(lab.output()).unwrap()), (2, second.0));
}

#[test]
fn without_a_trusted_clock_nothing_is_current_and_the_flag_only_takes_trust_away() {
    let lab = Lab::new();
    lab.record("one.json", &one(&[restored(OFFSITE, 10, 60)]));
    for (more, now) in [(&["--untrusted-clock"][..], Some(NOW)), (&["--untrusted-clock"], None), (&[], None)] {
        let (code, v, text, report) = lab.refresh(more, now);
        assert_eq!((code, &v["clock_qualified"], &v["overall_state"]), (3, &json!(false), &json!("unknown")));
        assert!(!report.clock_qualified() && text.contains("WARNING: evaluated without a trusted clock"), "{text}");
    }
    let (code, v, text, _) = lab.refresh(&[], Some(NOW));
    assert!(code == 0 && v["clock_qualified"] == true && !text.contains("WARNING"), "{text}");
}

#[test]
fn unsafe_places_and_evidence_are_refused_and_nothing_changes() {
    let lab = Lab::new();
    lab.record("one.json", &one(&[restored(OFFSITE, 10, 60)]));
    let (evidence, open) = (lab.0.at("evidence"), lab.0.at("open"));
    fs::create_dir(&open).unwrap();
    mode(&open, 0o755);
    symlink(lab.0.at("out"), lab.0.at("outlink")).unwrap();
    symlink(&evidence, lab.0.at("inlink")).unwrap();
    symlink(evidence.join("one.json"), lab.0.at("out").join("link.json")).unwrap();
    private_dir(lab.0.at("out").join("dir.json"));
    mode(&private_file(lab.0.at("out").join("wide.json"), b"{}"), 0o644);
    for (output, reason) in [
        (evidence.join("posture.json"), "posture_output_is_evidence"),
        (evidence.join("one.json"), "posture_output_is_evidence"),
        (open.join("posture.json"), "directory_permissions"),
        (lab.0.at("outlink").join("posture.json"), "symbolic_path_refused"),
        (lab.0.at("out").join("link.json"), "symbolic_path_refused"),
        (lab.0.at("out").join("dir.json"), "not_regular_file"),
        (lab.0.at("out").join("wide.json"), "file_permissions"),
        (lab.0.at("out").join("../out/posture.json"), "posture_path"),
        (lab.0.at("absent").join("posture.json"), "snapshot_directory"),
        (PathBuf::from("posture.json"), "absolute_path_required"),
        (PathBuf::from("/"), "invalid_path"),
    ] {
        lab.refused(&lab.options(&output), reason);
    }
    let output = lab.output();
    let from = |dir: &Path| {
        let mut paths = vec![("--evidence-dir", dir), ("--output", output.as_path())];
        paths.extend(ages());
        args(&[], &paths)
    };
    private_dir(lab.0.at("empty"));
    for (dir, reason) in [
        (open.clone(), "posture_directory"),
        (lab.0.at("inlink"), "posture_directory"),
        // A trailing slash does not get a link followed.
        (PathBuf::from(format!("{}/", lab.0.at("inlink").display())), "posture_directory"),
        (lab.0.at("absent"), "posture_directory"),
        (lab.0.at("empty"), "posture_evidence_missing"),
        (PathBuf::from("evidence"), "absolute_path_required"),
    ] {
        lab.refused(&from(&dir), reason);
    }
    // Below the evidence is refused too.
    let below = private_dir(evidence.join("below"));
    lab.refused(&lab.options(&below.join("posture.json")), "posture_output_is_evidence");
    fs::remove_dir(&below).unwrap();
    // And whatever is not evidence.
    for (name, bytes, reason) in [
        ("notes.txt", &b"x"[..], "posture_evidence_name"),
        ("bad.json", b"{", "invalid_json"),
        (
            "two.json",
            &[fs::read(evidence.join("one.json")).unwrap(), b"\n".to_vec()].concat(),
            "posture_evidence_not_canonical",
        ),
    ] {
        let path = private_file(evidence.join(name), bytes);
        lab.refused(&lab.options(&output), reason);
        fs::remove_file(path).unwrap();
    }
    symlink(lab.0.at("nowhere"), evidence.join("link.json")).unwrap();
    lab.refused(&lab.options(&output), "symbolic_path_refused");
}

#[test]
fn the_options_are_strict() {
    let lab = Lab::new();
    lab.record("one.json", &one(&[restored(OFFSITE, 10, 60)]));
    let all = lab.options(&lab.output());
    for at in (0..all.len()).step_by(2) {
        let mut missing = all.clone();
        missing.drain(at..at + 2);
        lab.refused(&missing, "invalid_arguments");
        let twice: Vec<String> = all.iter().chain(&all[at..at + 2]).cloned().collect();
        lab.refused(&twice, "invalid_arguments");
    }
    for extra in ["--apply", "--input", "--output-snapshot", "--trusted-clock"] {
        lab.refused(
            &all.iter().cloned().chain([extra.to_owned(), "1".to_owned()]).collect::<Vec<_>>(),
            "invalid_arguments",
        );
    }
    for age in ["0", "-1", "1.5", "31622401", "x"] {
        let mut bad = all.clone();
        *bad.last_mut().unwrap() = age.to_owned();
        lab.refused(&bad, "posture_max_age");
    }
}
