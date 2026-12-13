//! `backup-restore-drill`: real archives of made-up stores, in temporary directories.
use super::fixtures::{bundle, fingerprint, private_dir, private_file, remanifest, sha256, snapshot, sql};
use super::*;
use spud_backup::posture::BackupEvidence;

const VERB: &str = "backup-restore-drill";

/// An archive in `vault`, an empty `target`, and a `records` directory for evidence.
struct Lab {
    d: Dir,
    source: PathBuf,
    digest: String,
}
impl Lab {
    fn of(make: fn(&Path) -> (PathBuf, String)) -> Self {
        let d = Dir::new();
        let (source, digest) = make(d.0.path());
        for name in ["target", "records"] {
            private_dir(d.at(name));
        }
        Self { d, source, digest }
    }
    fn target(&self) -> PathBuf {
        self.d.at("target")
    }
    fn evidence(&self) -> PathBuf {
        self.d.at("records").join("evidence.json")
    }
    fn args(&self, words: &[&str], more: &[(&str, &Path)]) -> Vec<String> {
        let mut paths =
            vec![("--source", self.source.as_path()), ("--expected-digest", Path::new(self.digest.as_str()))];
        let target = self.target();
        if !more.iter().any(|(k, _)| *k == "--target-dir") {
            paths.push(("--target-dir", &target));
        }
        paths.extend(more);
        args(words, &paths)
    }
    fn run(&self, words: &[&str], more: &[(&str, &Path)]) -> (u8, String) {
        run(VERB, &self.args(words, more), &At(Some(NOW)))
    }
    /// Both ways, with no archive touched and nothing left in the target.
    fn drill(&self) -> (u8, Value, String) {
        let before = fingerprint(&self.d.at("vault"));
        let (code, text) = self.run(&[], &[]);
        let (again, json) = self.run(&["--json"], &[]);
        assert_eq!(code, again);
        assert_eq!(fingerprint(&self.d.at("vault")), before, "the archive was touched");
        assert_eq!(fs::read_dir(self.target()).unwrap().count(), 0, "something was left in the target");
        (code, serde_json::from_str(&json).unwrap(), text)
    }
    fn refused(&self, more: &[(&str, &Path)], reason: &str) -> String {
        let before = fingerprint(self.d.0.path());
        let (code, text) = self.run(&[], more);
        assert!(code == 2 && text.contains(&format!("REFUSED: {reason}\n")), "{reason}: {text}");
        let (code, json) = self.run(&["--json"], more);
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!((code, &v["status"], &v["reason"]), (2, &json!("refused"), &json!(reason)));
        assert_eq!(fingerprint(self.d.0.path()), before, "{reason}: something changed");
        text
    }
}

/// What `backup-posture-check` makes of evidence.
fn posture(evidence: &Value) -> (u8, Value) {
    let d = Dir::new();
    let input = d.save(evidence);
    let mut paths = vec![("--input", input.as_path())];
    paths.extend(super::backup_posture::ages());
    let (code, v, _) = both("backup-posture-check", &paths, Some(NOW));
    (code, v)
}
/// What an operator has to state by hand before a drill counts.
fn stated(evidence: &Value) -> Value {
    let mut v = evidence.clone();
    for (pointer, to) in [
        ("/targets/0/vaults/0/writable_by_target", json!("no")),
        ("/targets/0/vaults/0/shares_root_key", json!("no")),
        ("/targets/0/vaults/0/distinct_custody", json!("yes")),
        ("/targets/0/points/0/outcome", json!("passed")),
        ("/targets/0/points/0/written_at", json!(NOW - 3600)),
        ("/targets/0/points/0/verification/independent", json!("yes")),
    ] {
        v = with(v, pointer, to);
    }
    v
}

#[test]
fn a_good_archive_of_either_kind_is_zero_and_leaves_nothing() {
    for (make, kind) in [(bundle as fn(&Path) -> _, "bundle"), (snapshot, "snapshot")] {
        let lab = Lab::of(make);
        let (code, v, text) = lab.drill();
        assert_eq!((code, v["status"].as_str()), (0, Some("passed")), "{v}");
        for (member, want) in [
            ("schema", json!("spudguard.restore-drill.v1")),
            ("authority", json!("none")),
            ("failure", Value::Null),
            ("archive", json!(lab.digest)),
            ("source", json!(kind)),
            ("source_unchanged", json!(true)),
            ("archive_integrity", json!("passed")),
            ("restored_databases", json!("passed")),
            ("restored_files", json!("removed")),
            ("clock_qualified", json!(true)),
            ("drilled_at", json!(NOW)),
            ("trust_domain", json!("unknown")),
        ] {
            assert_eq!(v[member], want, "{member}");
        }
        let files: Vec<&String> = v["files"].as_object().unwrap().keys().collect();
        assert_eq!(files, ["archive.sqlite", "ledger.sqlite", "queue.sqlite"]);
        assert!(text.starts_with("RESTORE DRILL: PASSED\n"), "{text}");
        for line in [
            &format!("Archive: {} ({kind})\n", lab.digest),
            "  ok   archive integrity: passed\n",
            "  ok   restored databases: passed\n",
            "  ok   source unchanged: yes, read again after the drill\n",
            "Restored files: removed.",
            "CUSTODY NOT SHOWN: trust_domain is unknown\n",
            "the archive was only read",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
        assert!(!text.contains("BAD") && !text.contains("Evidence written"), "{text}");
        // A target may be used again after a drill that cleaned up.
        assert_eq!(lab.drill().0, 0);
    }
}

#[test]
fn an_archive_that_fails_is_three_and_still_leaves_evidence_of_it() {
    let truncated = |root: &Path| {
        let (path, _) = bundle(root);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
        let digest = sha256(&path);
        (path, digest)
    };
    // The digest of the archive is right, and one member is not what its manifest says.
    let altered = |root: &Path| {
        let (path, digest) = snapshot(root);
        sql(&path.join("queue.sqlite"), "UPDATE events SET result='{}'");
        (path, digest)
    };
    let short = |root: &Path| {
        let (path, digest) = snapshot(root);
        fs::remove_file(path.join("archive.sqlite")).unwrap();
        (path, digest)
    };
    // The job wrote all of this down faithfully, and the data is no good.
    let broken_chain = |root: &Path| {
        let (path, _) = snapshot(root);
        sql(&path.join("ledger.sqlite"), "UPDATE entries SET body='9' WHERE seq=2");
        let digest = remanifest(&path);
        (path, digest)
    };
    let no_table = |root: &Path| {
        let (path, _) = snapshot(root);
        sql(&path.join("queue.sqlite"), "DROP TABLE archived_events");
        let digest = remanifest(&path);
        (path, digest)
    };
    let other = |root: &Path| (bundle(root).0, "b".repeat(64));
    type Case = (fn(&Path) -> (PathBuf, String), &'static str, &'static str);
    let cases: [Case; 6] = [
        (truncated, "failed", "not_reached"),
        (altered, "failed", "not_reached"),
        (short, "failed", "not_reached"),
        (broken_chain, "passed", "failed"),
        (no_table, "passed", "failed"),
        (other, "failed", "not_reached"),
    ];
    for (n, (make, integrity, databases)) in cases.into_iter().enumerate() {
        let lab = Lab::of(make);
        let (code, v, text) = lab.drill();
        assert_eq!((code, v["status"].as_str()), (3, Some("failed")), "{n}: {v}");
        assert_eq!((&v["archive_integrity"], &v["restored_databases"]), (&json!(integrity), &json!(databases)), "{n}");
        let failure = v["failure"].as_str().unwrap();
        assert!(text.starts_with("RESTORE DRILL: FAILED\n"), "{text}");
        assert!(text.contains(&format!("Failure: {failure}\n")) && text.contains("BAD  restored databases"), "{text}");
        assert!(text.contains("CUSTODY NOT SHOWN"), "{text}");
        // The archive that is not the recorded one is never restored, so it is not read twice.
        let mismatch = failure == "drill_archive_mismatch";
        assert_eq!(mismatch, n == 5);
        assert_eq!(v["source_unchanged"], if mismatch { Value::Null } else { json!(true) });
        assert_eq!(v["restored_files"], if mismatch { "none" } else { "removed" });
        assert_eq!(text.contains("this is not the archive that was recorded"), mismatch, "{text}");

        // A failed drill is recorded, and no statement of the operator's turns it into a pass.
        let (code, _) = lab.run(&[], &[("--output-evidence", &lab.evidence())]);
        assert_eq!(code, 3);
        let recorded: Value = serde_json::from_slice(&fs::read(lab.evidence()).unwrap()).unwrap();
        let (code, report) = posture(&stated(&recorded));
        assert_eq!((code, &report["overall_state"]), (3, &json!("failed")), "{n}: {report}");
    }
}

#[test]
fn the_evidence_is_owner_only_exact_and_unproven_until_a_person_has_stated_the_rest() {
    let lab = Lab::of(bundle);
    let out = lab.evidence();
    let (code, json) = lab.run(&["--json"], &[("--output-evidence", &out)]);
    assert_eq!(code, 0, "{json}");
    let m = fs::symlink_metadata(&out).unwrap();
    assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
    let bytes = fs::read(&out).unwrap();
    let evidence = BackupEvidence::parse(&bytes).unwrap();
    assert_eq!(spud_proto::canonical(&evidence).unwrap().as_bytes(), bytes);
    let recorded: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&json).unwrap()["evidence"], recorded);
    assert_eq!(recorded["targets"][0]["points"][0]["restore"]["archive"], json!(lab.digest));
    let name = |of: &[u8]| json!(spud_proto::digest::sha256_hex(of).as_str());
    assert_eq!(recorded["targets"][0]["target"], name(super::super::restore_drill::UNSTATED_TARGET));
    assert_eq!(recorded["targets"][0]["vaults"][0]["vault"], name(super::super::restore_drill::UNSTATED_VAULT));

    // As it stands it proves nothing about custody, or even that this is a backup.
    let (code, report) = posture(&recorded);
    assert_eq!((code, &report["overall_state"]), (3, &json!("unknown")));
    assert_eq!(report["overall_trust_domain"], json!("unknown"));
    let (code, report) = posture(&stated(&recorded));
    assert_eq!((code, &report["overall_state"]), (0, &json!("disposable_restore_proven")), "{report}");
    // Every statement is needed.
    for (pointer, to) in [
        ("/targets/0/vaults/0/writable_by_target", json!("unknown")),
        ("/targets/0/vaults/0/shares_root_key", json!("yes")),
        ("/targets/0/vaults/0/distinct_custody", json!("unknown")),
        ("/targets/0/points/0/outcome", json!("unknown")),
        ("/targets/0/points/0/written_at", Value::Null),
        ("/targets/0/points/0/verification/independent", json!("unknown")),
    ] {
        assert_ne!(posture(&with(stated(&recorded), pointer, to)).0, 0, "{pointer}");
    }

    // Never over an earlier record, and that is settled before anything is restored.
    lab.refused(&[("--output-evidence", &out)], "snapshot_exists");
    assert_eq!(fs::read(&out).unwrap(), bytes);
}

#[test]
fn evidence_is_refused_where_it_would_touch_the_archive_or_the_target() {
    let lab = Lab::of(snapshot);
    fs::create_dir(lab.d.at("open")).unwrap();
    mode(&lab.d.at("open"), 0o755);
    symlink(lab.d.at("nowhere"), lab.d.at("link.json")).unwrap();
    for (path, reason) in [
        (lab.source.join("evidence.json"), "evidence_in_drill_directory"),
        (lab.target().join("evidence.json"), "evidence_in_drill_directory"),
        (lab.source.join("manifest.json"), "snapshot_exists"),
        (lab.d.at("link.json"), "snapshot_exists"),
        (lab.d.at("open").join("e.json"), "directory_permissions"),
        (lab.d.at("absent").join("e.json"), "snapshot_directory"),
        (PathBuf::from("e.json"), "absolute_path_required"),
    ] {
        lab.refused(&[("--output-evidence", &path)], reason);
    }
}

#[test]
fn restored_files_are_kept_only_when_asked_for_and_never_overwritten() {
    let lab = Lab::of(bundle);
    let before = fingerprint(&lab.source);
    let (code, text) = lab.run(&["--keep-restored"], &[]);
    assert!(code == 0 && text.contains("Restored files: KEPT, in restored under the target directory"), "{text}");
    let kept = lab.target().join("restored");
    for name in ["archive.sqlite", "ledger.sqlite", "queue.sqlite", "manifest.json"] {
        assert_eq!(fs::metadata(kept.join(name)).unwrap().mode() & 0o7777, 0o600, "{name}");
    }
    let text = lab.refused(&[], "drill_target_not_empty");
    assert!(text.contains("The target must be an existing, empty 0700 directory"), "{text}");
    assert_eq!(fingerprint(&lab.source), before);
    // Kept files of a drill that failed, for a look at what is wrong with them.
    let lab = Lab::of(|root| {
        let (path, _) = snapshot(root);
        sql(&path.join("ledger.sqlite"), "UPDATE entries SET body='9' WHERE seq=2");
        let digest = remanifest(&path);
        (path, digest)
    });
    let (code, json) = lab.run(&["--keep-restored", "--json"], &[]);
    assert_eq!((code, &serde_json::from_str::<Value>(&json).unwrap()["restored_files"]), (3, &json!("kept")));
    assert!(lab.target().join("restored/ledger.sqlite").exists());
}

#[test]
fn only_an_existing_empty_private_directory_is_a_target() {
    let lab = Lab::of(snapshot);
    let full = private_dir(lab.d.at("full"));
    private_file(full.join("mine"), b"precious");
    for (name, bits) in [("open", 0o755), ("tight", 0o500)] {
        mode(&private_dir(lab.d.at(name)), bits);
    }
    let public = private_dir(lab.d.at("public"));
    private_dir(public.join("inner"));
    mode(&public, 0o711);
    private_file(lab.d.at("file"), b"");
    symlink(lab.target(), lab.d.at("link")).unwrap();
    for (path, reason) in [
        (lab.d.at("absent"), "drill_target_missing"),
        (full.clone(), "drill_target_not_empty"),
        (lab.d.at("open"), "drill_target_permissions"),
        (lab.d.at("tight"), "drill_target_permissions"),
        (public.join("inner"), "drill_target_permissions"),
        (lab.d.at("file"), "drill_target_permissions"),
        (lab.d.at("link"), "drill_target_symlink"),
        (lab.d.at("link/"), "drill_target_symlink"),
        (lab.source.clone(), "drill_target_not_empty"),
        (PathBuf::from("target"), "absolute_path_required"),
    ] {
        lab.refused(&[("--target-dir", &path)], reason);
    }
    assert_eq!(fs::read(full.join("mine")).unwrap(), b"precious");
    // Inside the archive, which is what must not change.
    private_dir(lab.source.join("inner"));
    lab.refused(&[("--target-dir", &lab.source.join("inner"))], "drill_target_inside_source");
    mode(&lab.d.at("tight"), 0o700);
}

#[test]
fn only_a_private_archive_by_its_own_name_is_a_source() {
    let mut lab = Lab::of(bundle);
    let real = lab.source.clone();
    symlink(&real, lab.d.at("link")).unwrap();
    symlink(lab.d.at("vault"), lab.d.at("dirlink")).unwrap();
    let readable = private_file(lab.d.at("readable"), &fs::read(&real).unwrap());
    mode(&readable, 0o644);
    let empty = private_dir(lab.d.at("empty"));
    let stray = private_dir(lab.d.at("stray"));
    private_file(stray.join("notes.txt"), b"x");
    let socket = std::os::unix::net::UnixListener::bind(lab.d.at("socket")).unwrap();
    for (path, reason) in [
        (lab.d.at("absent"), "drill_source_missing"),
        (lab.d.at("link"), "symbolic_path_refused"),
        (lab.d.at("dirlink/"), "symbolic_path_refused"),
        (lab.d.at("socket"), "drill_source_kind"),
        (readable, "segment_permissions"),
        (empty, "missing_bundle_member"),
        (stray, "snapshot_member"),
        (PathBuf::from("bundle.tar.gz"), "absolute_path_required"),
    ] {
        lab.source = path;
        lab.refused(&[], reason);
    }
    drop(socket);
    lab.source = real;
    for bad in ["B".repeat(64), "b".repeat(63), "0".repeat(64), "sha256:".to_owned() + &"b".repeat(64)] {
        lab.digest = bad;
        let text = lab.refused(&[], "drill_archive_digest");
        assert!(text.contains("64 lowercase hex digits"), "{text}");
    }
}

#[test]
fn the_options_are_strict_and_the_time_is_the_hosts() {
    let lab = Lab::of(bundle);
    let all = lab.args(&[], &[]);
    for at in (0..all.len()).step_by(2) {
        let mut missing = all.clone();
        missing.drain(at..at + 2);
        let mut twice = all.clone();
        twice.extend_from_slice(&all[at..at + 2]);
        for bad in [missing, twice] {
            let (code, out) = run(VERB, &bad, &At(Some(NOW)));
            assert!(code == 2 && out.contains("invalid_arguments"), "{bad:?}: {out}");
        }
    }
    for extra in [vec!["--apply"], vec!["--now", "1"], vec!["--json", "--json"], vec!["--output-snapshot", "/x"]] {
        let (code, out) = lab.run(&extra, &[]);
        assert!(code == 2 && out.contains("invalid_arguments"), "{extra:?}: {out}");
    }
    // A host without a trusted clock still drills, and says the evidence carries no time.
    let (code, out) = run(VERB, &lab.args(&["--json"], &[]), &At(None));
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, &v["clock_qualified"], &v["drilled_at"]), (0, &json!(false), &Value::Null));
    assert_eq!(v["evidence"]["targets"][0]["points"][0]["restore"]["at"], Value::Null);
    let (_, text) = run(VERB, &lab.args(&[], &[]), &At(None));
    assert!(text.contains("without a trusted clock on this host"), "{text}");
    assert_eq!(posture(&stated(&v["evidence"])).0, 3);
}
