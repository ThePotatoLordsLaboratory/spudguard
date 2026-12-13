//! `backup-restore-drill` and `case-custody-audit` at the real entry point: exit codes, the
//! longest command line, and the files. The rest is tested beside the code.
#![forbid(unsafe_code)]
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

#[path = "../src/operator_check/tests/fixtures.rs"]
mod fixtures;
use fixtures::{Stores, bundle, case_id, fingerprint, private_dir, remanifest, snapshot, sql};

fn directory() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_spudctl")).env_clear().args(args).output().unwrap();
    assert_eq!(String::from_utf8(out.stderr).unwrap(), "");
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}
fn is_private(path: &Path) -> bool {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777 == 0o600
}

#[test]
fn a_drill_passes_fails_or_is_refused_and_the_archive_stays_as_it_was() {
    let d = directory();
    let (source, digest) = bundle(d.path());
    let (target, records) = (private_dir(d.path().join("target")), private_dir(d.path().join("records")));
    let before = fingerprint(&d.path().join("vault"));
    let drill = |digest: &str, target: &Path, more: &[&str]| {
        let mut args = vec!["backup-restore-drill", "--source", source.to_str().unwrap()];
        args.extend(["--target-dir", target.to_str().unwrap(), "--expected-digest", digest]);
        args.extend(more);
        run(&args)
    };
    let (good, bad) = (records.join("good.json"), records.join("bad.json"));
    let (code, out) = drill(&digest, &target, &["--json", "--output-evidence", good.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (&v["status"], &v["source_unchanged"], &v["trust_domain"]),
        (&json!("passed"), &json!(true), &json!("unknown"))
    );
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&good).unwrap()).unwrap(), v["evidence"]);
    assert!(is_private(&good) && spud_backup::posture::BackupEvidence::parse(&fs::read(&good).unwrap()).is_ok());
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);

    let (code, out) = drill(&"b".repeat(64), &target, &["--output-evidence", bad.to_str().unwrap()]);
    assert!(code == 3 && out.starts_with("RESTORE DRILL: FAILED\n"), "{out}");
    assert!(is_private(&bad) && out.contains("drill_archive_mismatch") && out.contains("Evidence written"), "{out}");
    let (code, out) = drill(&digest, &d.path().join("absent"), &[]);
    assert!(code == 2 && out.contains("REFUSED: drill_target_missing\n"), "{out}");
    let (code, out) = drill(&digest, &target, &["--output-evidence", good.to_str().unwrap()]);
    assert!(code == 2 && out.contains("REFUSED: snapshot_exists\n"), "{out}");

    // The longest command line it takes, and a target that is then no longer empty.
    let more = records.join("more.json");
    let (code, out) =
        drill(&digest, &target, &["--keep-restored", "--json", "--output-evidence", more.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(is_private(&target.join("restored/queue.sqlite")));
    let (code, out) = drill(&digest, &target, &[]);
    assert!(code == 2 && out.contains("REFUSED: drill_target_not_empty\n"), "{out}");
    assert_eq!(fingerprint(&d.path().join("vault")), before);

    // The evidence goes straight into the posture check, which will not take it for proof.
    let ages = ["--max-backup-age-secs", "3600", "--max-verify-age-secs", "3600", "--max-restore-age-secs", "3600"];
    let mut args = vec!["backup-posture-check", "--input", good.to_str().unwrap()];
    args.extend(ages);
    let (code, out) = run(&args);
    assert!(code == 3 && out.contains("BACKUP POSTURE: UNKNOWN\n"), "{out}");
}

#[test]
fn a_drill_finds_bad_data_behind_a_right_digest() {
    let d = directory();
    let (source, _) = snapshot(d.path());
    sql(&source.join("ledger.sqlite"), "UPDATE entries SET body='9' WHERE seq=2");
    let digest = remanifest(&source);
    let target = private_dir(d.path().join("target"));
    let (source, target) = (source.to_str().unwrap(), target.to_str().unwrap());
    let (code, out) =
        run(&["backup-restore-drill", "--source", source, "--target-dir", target, "--expected-digest", &digest]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("ok   archive integrity: passed") && out.contains("BAD  restored databases: failed"), "{out}");
}

#[test]
fn an_audit_is_clean_finds_something_or_is_refused_and_the_stores_stay_as_they_were() {
    let d = directory();
    let s = Stores::new(d.path());
    let records = private_dir(d.path().join("records"));
    let named = s.named();
    let audit = |more: &[&str]| {
        let mut args = vec!["case-custody-audit"];
        args.extend(named.iter().map(String::as_str));
        args.extend(more);
        run(&args)
    };
    let before = fingerprint(&s.0);
    let first = records.join("first.json");
    let (code, out) = audit(&["--output-snapshot", first.to_str().unwrap()]);
    assert!(code == 0 && out.starts_with("CASE CUSTODY: NO ANOMALY FOUND\n"), "{out}");
    assert!(out.contains(&format!("stored_incomplete case:{}\n", case_id("unfinished"))), "{out}");
    let bytes = fs::read(&first).unwrap();
    assert!(is_private(&first) && spud_cases::custody_audit::parse(&bytes).is_ok());
    // The longest command line it takes.
    let second = records.join("second.json");
    let more = ["--baseline", first.to_str().unwrap(), "--json", "--output-snapshot", second.to_str().unwrap()];
    let (code, out) = audit(&more);
    assert_eq!((code, out.trim_end().as_bytes()), (0, fs::read(&second).unwrap().as_slice()));
    let (code, out) = audit(&more);
    assert!(code == 2 && out.contains("\"reason\":\"snapshot_exists\""), "{out}");
    assert_eq!(fingerprint(&s.0), before);

    sql(&s.queue(), "UPDATE notification_counters SET value=0");
    let (code, out) = audit(&["--baseline", first.to_str().unwrap()]);
    assert!(code == 3 && out.contains("counter_fell counter:notification.failed"), "{out}");
    let (code, out) = run(&["case-custody-audit", "--db", s.queue().to_str().unwrap()]);
    assert!(code == 0 && out.contains("WARNING: NOT CHECKED"), "{out}");
    let (code, out) = run(&["case-custody-audit", "--db", s.closings().to_str().unwrap()]);
    assert!(code == 2 && out.contains("REFUSED: custody_store_schema\n"), "{out}");
}

/// What a drill keeps is a queue and an archive, so it can be audited in their place.
#[test]
fn restored_stores_can_be_audited_instead_of_the_live_ones() {
    let d = directory();
    let s = Stores::new(d.path());
    let copy = private_dir(d.path().join("copy"));
    for name in ["queue.sqlite", "archive.sqlite"] {
        fixtures::private_file(copy.join(name), &fs::read(s.0.join(name)).unwrap());
    }
    let (db, dir) = (copy.join("queue.sqlite"), copy.to_str().unwrap());
    let (code, out) = run(&["case-custody-audit", "--db", db.to_str().unwrap(), "--archive-dir", dir]);
    assert!(code == 0 && out.contains("cases: 4 (3 in the queue, 1 archived, 0 sealed)"), "{out}");
}
