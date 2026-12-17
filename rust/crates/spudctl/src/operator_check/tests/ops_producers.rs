//! Offline tests for `backup-evidence-record`, `posture-eval` and `intel-bundle`.
//! Synthetic fixtures and injected clocks only; no network, daemon or live store is touched.
use super::backup_posture::ages;
use super::fixtures::{bundle, fingerprint, private_dir, private_file};
use super::*;
use spud_backup::FileFact;
use spud_backup::posture::{BackupEvidence, BackupPosture, EvaluationClock, MaxAges, PostureState, TrustDomain};
use spud_backup::posture_writer::{EvidenceSource, refresh_posture_snapshot};
use spud_intel::context::{Authority, IntelLookup};
use spud_intel::manifest::{FeedAdmission, FeedManifest, FeedSchema, IntelConfig};
use spud_intel::posture::Outcome as PackOutcome;
use spud_intel::posture_pack::{EvidenceState, PACK_SCHEMA, PostureReport, REPORT_SCHEMA, SNAPSHOT_SCHEMA};
use spud_intel::reload::{FeedFiles, ReloadOutcome, ReloadableIntel};
use spud_intel::threat_brief::AlertContext;
use spud_proto::digest::sha256_hex;
use spudd::live_backup::{
    Counts, FORMAT, FORMAT_VERSION, LAST_BACKUP_FILE, LAST_BACKUP_SCHEMA, LastBackup, MANIFEST_FILE, Manifest,
    SNAPSHOTS_DIR, manifest_bytes,
};
use std::collections::BTreeMap;

const DAY: i64 = 86_400;

// ---- backup-evidence-record ----

/// Create a realistic `spudd backup-live --out` directory (`last-backup.json` +
/// `snapshots/<snap>/manifest.json`) with a valid self-digest.
fn make_live_backup_dir(root: &Path, snap_name: &str, created: i64, written_at: i64) -> (PathBuf, String) {
    let out = private_dir(root.join("live-backup"));
    let snapshots = private_dir(out.join(SNAPSHOTS_DIR));
    let snap_dir = private_dir(snapshots.join(snap_name));

    let mut files = BTreeMap::new();
    for (i, member) in ["SHADOW-LIVE", "shadow-queue.sqlite", "follow.sqlite"].into_iter().enumerate() {
        files.insert(
            member.to_owned(),
            FileFact { size: 4096 + (i as u64) * 1024, sha256: format!("{:064x}", i + 10) },
        );
    }
    let counts = Counts {
        hot_cases: 3,
        archived_markers: 1,
        cold_waiting: 0,
        sealed_parts: 0,
        sealed_records: 0,
        sealed_bytes: 0,
        prepared_parts: 0,
        evidence_parts: 0,
        evidence_records: 0,
        evidence_bytes: 0,
        evidence_expired: 0,
    };
    let mut manifest = Manifest {
        format: FORMAT.to_owned(),
        format_version: FORMAT_VERSION,
        written_by: "spudd-fixture".to_owned(),
        created,
        files,
        counts,
        follow: Vec::new(),
        digest: String::new(),
    };
    let m_bytes = manifest_bytes(&mut manifest).unwrap();
    let digest = manifest.digest.clone();
    private_file(snap_dir.join(MANIFEST_FILE), &m_bytes);

    let last = LastBackup {
        schema: LAST_BACKUP_SCHEMA.to_owned(),
        snapshot: snap_name.to_owned(),
        created,
        written_at,
        counts,
        parts_copied: 0,
        parts_reused: 0,
        bytes_copied: 16_384,
        hold_ms: 12,
        hold_attempts: 1,
        pre_copy_ms: 4,
        pre_copy_restarts: 0,
        copied_in_hold: Vec::new(),
    };
    let mut l_bytes = serde_json::to_vec(&last).unwrap();
    l_bytes.push(b'\n');
    private_file(out.join(LAST_BACKUP_FILE), &l_bytes);
    (out, digest)
}

#[test]
fn backup_evidence_record_round_trips_through_posture_refresh_and_replaces_atomically() {
    let d = Dir::new();
    let (backup_dir, digest) = make_live_backup_dir(d.0.path(), "snap-1800000000-aa11", NOW - 120, NOW - 60);
    let evidence_dir = private_dir(d.at("evidence"));
    let reports_dir = private_dir(d.at("reports"));
    let evidence_file = evidence_dir.join("shadow-live.json");
    let posture_file = reports_dir.join("backup-posture.json");

    let before_backup = fingerprint(&backup_dir);

    // 1. Honest local custody (same root key domain), unverified write.
    let base_args = args(
        &[
            "--target-id",
            "shadow-manager-1",
            "--vault-id",
            "shadow-local-vault",
            "--writable-by-target",
            "yes",
            "--shares-root-key",
            "yes",
            "--distinct-custody",
            "no",
        ],
        &[("--backup-dir", &backup_dir), ("--output", &evidence_file)],
    );
    let (code, text) = run("backup-evidence-record", &base_args, &At(Some(NOW)));
    assert_eq!(code, 0, "{text}");
    assert!(text.starts_with("BACKUP EVIDENCE RECORDED: snap-1800000000-aa11\n"), "{text}");

    let mut json_args = base_args.clone();
    json_args.push("--json".into());
    let first_ino = fs::symlink_metadata(&evidence_file).unwrap().ino();
    let open_reader = fs::File::open(&evidence_file).unwrap();
    let (code, raw_json) = run("backup-evidence-record", &json_args, &At(Some(NOW)));
    assert_eq!(code, 0, "{raw_json}");
    let summary: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(summary["status"], "recorded");
    assert_eq!(summary["archive"], digest);
    assert_eq!(summary["target"], sha256_hex(b"shadow-manager-1").as_str());
    assert_eq!(summary["vault"], sha256_hex(b"shadow-local-vault").as_str());
    assert_eq!(summary["trust_domain"], "same_root_key_domain");

    // Atomic replacement: new inode, mode 0600, no trailing newline, backup dir untouched.
    assert_eq!(fingerprint(&backup_dir), before_backup);
    let meta = fs::symlink_metadata(&evidence_file).unwrap();
    assert!(meta.is_file() && meta.mode() & 0o7777 == 0o600 && meta.nlink() == 1);
    assert_ne!(meta.ino(), first_ino);
    drop(open_reader);

    let ev_bytes = fs::read(&evidence_file).unwrap();
    let parsed_ev = BackupEvidence::parse(&ev_bytes).unwrap();
    assert_eq!(spud_proto::canonical(&parsed_ev).unwrap().as_bytes(), ev_bytes);

    // Direct spud_backup::posture_writer::refresh_posture_snapshot check.
    let direct = refresh_posture_snapshot(
        EvidenceSource::Directory(&evidence_dir),
        &posture_file,
        MaxAges { backup: DAY, verification: 7 * DAY, restore: 30 * DAY },
        EvaluationClock::Qualified(NOW),
    )
    .unwrap();
    assert_eq!(direct.overall_state(), PostureState::BackupWritten);
    assert_eq!(direct.overall_trust_domain(), TrustDomain::SameRootKeyDomain);

    // CLI round-trip through `backup-posture-refresh`: exit 3 (same_root_key_domain + backup_written).
    let mut refresh_paths = vec![("--evidence-dir", evidence_dir.as_path()), ("--output", posture_file.as_path())];
    refresh_paths.extend(ages());
    let (r_code, r_val, _) = both("backup-posture-refresh", &refresh_paths, Some(NOW));
    assert_eq!((r_code, r_val["overall_state"].as_str()), (3, Some("backup_written")), "{r_val}");

    // 2. Independent custody + independent verification (without restore drill yet): exit 4 (degraded).
    let target_hex = sha256_hex(b"shadow-manager-1").to_string();
    let vault_hex = sha256_hex(b"offsite-vault").to_string();
    let verified_args = args(
        &[
            "--target-digest",
            &target_hex,
            "--vault-digest",
            &vault_hex,
            "--writable-by-target",
            "no",
            "--shares-root-key",
            "no",
            "--distinct-custody",
            "yes",
            "--verified",
            "yes",
            "--verified-independent",
            "yes",
            "--json",
        ],
        &[("--backup-dir", &backup_dir), ("--output", &evidence_file)],
    );
    let (code, out) = run("backup-evidence-record", &verified_args, &At(Some(NOW)));
    assert_eq!(code, 0, "{out}");
    let (r_code, r_val, _) = both("backup-posture-refresh", &refresh_paths, Some(NOW));
    assert_eq!(
        (r_code, r_val["result"].as_str(), r_val["overall_state"].as_str(), r_val["overall_trust_domain"].as_str()),
        (4, Some("degraded"), Some("integrity_verified"), Some("independent_custody")),
        "{r_val}"
    );
}

#[test]
fn backup_evidence_record_combines_cleanly_with_restore_drill_both_ways() {
    let d = Dir::new();
    let (backup_dir, live_digest) = make_live_backup_dir(d.0.path(), "snap-1800000000-bb22", NOW - 300, NOW - 240);
    let evidence_dir = private_dir(d.at("evidence"));
    let drills_dir = private_dir(d.at("drills"));
    let reports_dir = private_dir(d.at("reports"));
    let drill_target = private_dir(d.at("drill-target"));

    // Run a real `backup-restore-drill` on a real v1 bundle, saving its unstated evidence.
    let (bundle_path, bundle_digest) = bundle(d.0.path());
    let raw_drill_file = drills_dir.join("bundle-drill.json");
    let drill_args = args(
        &["--expected-digest", &bundle_digest, "--json"],
        &[
            ("--source", &bundle_path),
            ("--target-dir", &drill_target),
            ("--output-evidence", &raw_drill_file),
        ],
    );
    let (d_code, d_out) = run("backup-restore-drill", &drill_args, &At(Some(NOW - 60)));
    assert_eq!(d_code, 0, "{d_out}");

    // Mode A: Coexistence in `--evidence-dir` without custody or duplicate-point conflict.
    let live_ev = evidence_dir.join("live.json");
    let rec_args = args(
        &[
            "--target-id",
            "shadow-manager-1",
            "--vault-id",
            "offsite-vault",
            "--writable-by-target",
            "no",
            "--shares-root-key",
            "no",
            "--distinct-custody",
            "yes",
        ],
        &[("--backup-dir", &backup_dir), ("--output", &live_ev)],
    );
    assert_eq!(run("backup-evidence-record", &rec_args, &At(Some(NOW))).0, 0);
    private_file(evidence_dir.join("unstated-drill.json"), &fs::read(&raw_drill_file).unwrap());

    let posture_file = reports_dir.join("posture.json");
    let mut refresh_paths = vec![("--evidence-dir", evidence_dir.as_path()), ("--output", posture_file.as_path())];
    refresh_paths.extend(ages());
    let (r_code, r_val, _) = both("backup-posture-refresh", &refresh_paths, Some(NOW));
    // Two distinct targets (shadow-manager-1 + unstated drill placeholder): zero custody conflict!
    assert_eq!((r_code, r_val["targets"].as_u64()), (3, Some(2)), "{r_val}");
    fs::remove_file(evidence_dir.join("unstated-drill.json")).unwrap();

    // Passing `--restore-evidence` for a DIFFERENT archive digest must fail closed.
    let mismatch_args = args(
        &[
            "--target-id",
            "shadow-manager-1",
            "--vault-id",
            "offsite-vault",
            "--writable-by-target",
            "no",
            "--shares-root-key",
            "no",
            "--distinct-custody",
            "yes",
            "--json",
        ],
        &[
            ("--backup-dir", &backup_dir),
            ("--restore-evidence", &raw_drill_file),
            ("--output", &live_ev),
        ],
    );
    let (m_code, m_out) = run("backup-evidence-record", &mismatch_args, &At(Some(NOW)));
    assert_eq!(m_code, 2, "{m_out}");
    assert!(m_out.contains("restore_evidence_archive_mismatch"), "{m_out}");

    // Mode B: Merge matching restore drill evidence (`UNSTATED_TARGET`/`UNSTATED_VAULT`, same archive digest)
    // into `backup-evidence-record` -> `backup-posture-refresh` achieves exit 0 (`proven`)!
    let mut matching_drill: Value = serde_json::from_slice(&fs::read(&raw_drill_file).unwrap()).unwrap();
    matching_drill = with(matching_drill, "/targets/0/points/0/archive", json!(live_digest));
    matching_drill = with(matching_drill, "/targets/0/points/0/verification/archive", json!(live_digest));
    matching_drill = with(matching_drill, "/targets/0/points/0/restore/archive", json!(live_digest));
    let matching_parsed = BackupEvidence::parse(matching_drill.to_string().as_bytes()).unwrap();
    let matching_drill_file = private_file(
        drills_dir.join("live-drill.json"),
        spud_proto::canonical(&matching_parsed).unwrap().as_bytes(),
    );

    let merged_args = args(
        &[
            "--target-id",
            "shadow-manager-1",
            "--vault-id",
            "offsite-vault",
            "--writable-by-target",
            "no",
            "--shares-root-key",
            "no",
            "--distinct-custody",
            "yes",
            "--verified-independent",
            "yes",
            "--json",
        ],
        &[
            ("--backup-dir", &backup_dir),
            ("--restore-evidence", &matching_drill_file),
            ("--output", &live_ev),
        ],
    );
    let (code, out) = run("backup-evidence-record", &merged_args, &At(Some(NOW)));
    assert_eq!(code, 0, "{out}");
    let summary: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(summary["restore_attested"], true);
    assert_eq!(summary["verification"], "passed_independent");

    let (r_code, r_val, r_text) = both("backup-posture-refresh", &refresh_paths, Some(NOW));
    assert_eq!(
        (r_code, r_val["result"].as_str(), r_val["overall_state"].as_str(), r_val["overall_trust_domain"].as_str()),
        (0, Some("proven"), Some("disposable_restore_proven"), Some("independent_custody")),
        "{r_val}"
    );
    assert!(r_text.starts_with("BACKUP POSTURE REFRESHED: RESTORE-PROVEN AND INDEPENDENT\n"), "{r_text}");
    let snap = BackupPosture::parse(&fs::read(&posture_file).unwrap()).unwrap();
    assert_eq!(snap.targets().len(), 1);
}

#[test]
fn backup_evidence_record_refuses_missing_manifest_corrupt_digest_symlinks_and_missing_custody() {
    let d = Dir::new();
    let (backup_dir, _) = make_live_backup_dir(d.0.path(), "snap-1800000000-cc33", NOW - 120, NOW - 60);
    let out_dir = private_dir(d.at("out"));
    let output = out_dir.join("ev.json");

    let expect_refused = |cmd_args: &[String], reason: &str| {
        let (code, text) = run("backup-evidence-record", cmd_args, &At(Some(NOW)));
        assert_eq!(code, 2, "expected 2 ({reason}), got {code}: {text}");
        assert!(text.contains(&format!("REFUSED: {reason}\n")), "{reason}: {text}");
        let mut j = cmd_args.to_vec();
        j.push("--json".into());
        let (j_code, j_out) = run("backup-evidence-record", &j, &At(Some(NOW)));
        let v: Value = serde_json::from_str(&j_out).unwrap();
        assert_eq!((j_code, v["status"].as_str(), v["reason"].as_str()), (2, Some("refused"), Some(reason)), "{v}");
    };

    // 1. Missing custody flags (each of the three is mandatory).
    for omit in ["--writable-by-target", "--shares-root-key", "--distinct-custody"] {
        let mut words = vec![
            "--target-id",
            "host-a",
            "--vault-id",
            "vault-a",
            "--writable-by-target",
            "no",
            "--shares-root-key",
            "no",
            "--distinct-custody",
            "yes",
        ];
        if let Some(pos) = words.iter().position(|w| *w == omit) {
            words.drain(pos..pos + 2);
        }
        expect_refused(
            &args(&words, &[("--backup-dir", &backup_dir), ("--output", &output)]),
            "missing_custody_flags",
        );
    }

    // 2. Invalid custody value, unstated placeholders, zero digest, output inside backup dir.
    expect_refused(
        &args(
            &[
                "--target-id",
                "host-a",
                "--vault-id",
                "vault-a",
                "--writable-by-target",
                "maybe",
                "--shares-root-key",
                "no",
                "--distinct-custody",
                "yes",
            ],
            &[("--backup-dir", &backup_dir), ("--output", &output)],
        ),
        "invalid_custody_flag",
    );
    expect_refused(
        &args(
            &[
                "--target-digest",
                &"0".repeat(64),
                "--vault-id",
                "vault-a",
                "--writable-by-target",
                "no",
                "--shares-root-key",
                "no",
                "--distinct-custody",
                "yes",
            ],
            &[("--backup-dir", &backup_dir), ("--output", &output)],
        ),
        "posture_digest_zero",
    );
    expect_refused(
        &args(
            &[
                "--target-id",
                "spudguard.restore-drill.target-not-stated",
                "--vault-id",
                "vault-a",
                "--writable-by-target",
                "no",
                "--shares-root-key",
                "no",
                "--distinct-custody",
                "yes",
            ],
            &[("--backup-dir", &backup_dir), ("--output", &output)],
        ),
        "posture_target_unstated",
    );
    let inside_backup = backup_dir.join("ev.json");
    expect_refused(
        &args(
            &[
                "--target-id",
                "host-a",
                "--vault-id",
                "vault-a",
                "--writable-by-target",
                "no",
                "--shares-root-key",
                "no",
                "--distinct-custody",
                "yes",
            ],
            &[("--backup-dir", &backup_dir), ("--output", &inside_backup)],
        ),
        "evidence_in_backup_directory",
    );

    // 3. Symlink paths (backup-dir symlink, output symlink, parent symlink, `..` path).
    let valid_flags = [
        "--target-id",
        "host-a",
        "--vault-id",
        "vault-a",
        "--writable-by-target",
        "no",
        "--shares-root-key",
        "no",
        "--distinct-custody",
        "yes",
    ];
    let backup_link = d.at("backup-link");
    symlink(&backup_dir, &backup_link).unwrap();
    expect_refused(&args(&valid_flags, &[("--backup-dir", &backup_link), ("--output", &output)]), "symbolic_path_refused");

    let out_link = out_dir.join("link.json");
    symlink(d.at("nowhere"), &out_link).unwrap();
    expect_refused(&args(&valid_flags, &[("--backup-dir", &backup_dir), ("--output", &out_link)]), "symbolic_path_refused");

    let out_dir_link = d.at("out-dir-link");
    symlink(&out_dir, &out_dir_link).unwrap();
    let via_dir_link = out_dir_link.join("ev.json");
    expect_refused(
        &args(&valid_flags, &[("--backup-dir", &backup_dir), ("--output", &via_dir_link)]),
        "symbolic_path_refused",
    );

    let dotdot = out_dir.join("../out/ev.json");
    expect_refused(&args(&valid_flags, &[("--backup-dir", &backup_dir), ("--output", &dotdot)]), "posture_path");

    // 4. Corrupt manifest digest (`backup_manifest_digest`) and missing manifest (`backup_manifest_missing`).
    let manifest_path = backup_dir.join(SNAPSHOTS_DIR).join("snap-1800000000-cc33").join(MANIFEST_FILE);
    let orig_manifest = fs::read(&manifest_path).unwrap();
    let mut tampered: Value = serde_json::from_slice(&orig_manifest).unwrap();
    tampered = with(tampered, "/digest", json!("f".repeat(64)));
    private_file(manifest_path.clone(), tampered.to_string().as_bytes());
    expect_refused(
        &args(&valid_flags, &[("--backup-dir", &backup_dir), ("--output", &output)]),
        "backup_manifest_digest",
    );

    fs::remove_file(&manifest_path).unwrap();
    expect_refused(
        &args(&valid_flags, &[("--backup-dir", &backup_dir), ("--output", &output)]),
        "backup_manifest_missing",
    );
    assert!(!output.exists());
}

// ---- posture-eval ----

fn posture_pack_fixture() -> Value {
    json!({
        "schema": PACK_SCHEMA,
        "pack_id": "pack-core-1",
        "host_id": "host-alpha",
        "authored_at": NOW - 5 * DAY,
        "expires_at": NOW + 30 * DAY,
        "max_snapshot_age_secs": DAY,
        "listeners": [
            {"proto": "tcp", "port": 22, "bind": "private", "management": true},
            {"proto": "tcp", "port": 443, "bind": "wildcard"}
        ],
        "management_paths": [
            {"id": "admin-ui", "port": 443, "path": "/admin", "bind": "loopback"}
        ],
        "configs": [
            {"id": "sshd", "class": "ssh", "path": "/etc/ssh/sshd_config", "sha256": "a".repeat(64)}
        ],
        "containers": [
            {"id": "dns-helper", "host_network": true}
        ],
        "backup": {"protected": true, "max_age_secs": 7 * DAY}
    })
}

fn posture_snapshot_clean() -> Value {
    json!({
        "schema": SNAPSHOT_SCHEMA,
        "host_id": "host-alpha",
        "retrieved_at": NOW - 300,
        "expires_at": NOW + 7 * DAY,
        "listeners_complete": true,
        "listeners": [
            {"proto": "tcp", "port": 22, "address": "127.0.0.1"},
            {"proto": "tcp", "port": 443, "address": "0.0.0.0"}
        ],
        "published_paths_complete": true,
        "published_paths": [
            {"port": 443, "address": "127.0.0.1", "path": "/admin"}
        ],
        "configs": [
            {"path": "/etc/ssh/sshd_config", "sha256": "a".repeat(64), "observed_at": NOW - 400}
        ],
        "containers_complete": true,
        "containers": [
            {
                "id": "dns-helper",
                "privileged": false,
                "host_network": true,
                "host_pid": false,
                "host_ipc": false,
                "mounts": [{"host_path": "/srv/dns", "writable": true}]
            }
        ],
        "backup": {"state": "verified", "verified_at": NOW - DAY}
    })
}

#[test]
fn posture_eval_clean_drift_and_clock_discipline_write_valid_canonical_reports() {
    let d = Dir::new();
    let in_dir = private_dir(d.at("in"));
    let out_dir = private_dir(d.at("out"));
    let pack_path = private_file(in_dir.join("pack.json"), posture_pack_fixture().to_string().as_bytes());
    let clean_snap = private_file(in_dir.join("snap-clean.json"), posture_snapshot_clean().to_string().as_bytes());
    let report_path = out_dir.join("posture-report.json");

    // 1. Untrusted clock without `--untrusted-clock` is refused (exit 2) and writes nothing.
    let clean_paths = [
        ("--pack", pack_path.as_path()),
        ("--snapshot", clean_snap.as_path()),
        ("--output", report_path.as_path()),
    ];
    let (code, v, text) = both("posture-eval", &clean_paths, None);
    assert_eq!((code, v["status"].as_str(), v["reason"].as_str()), (2, Some("refused"), Some("time_untrusted")), "{v}");
    assert!(text.contains("REFUSED: time_untrusted") && !report_path.exists());

    // 2. Clean snapshot with trusted clock: exit 0, canonical `0600` report parses back via `PostureReport::parse`.
    let (code, v, text) = both("posture-eval", &clean_paths, Some(NOW));
    assert_eq!((code, v["outcome"].as_str(), v["finding_count"].as_u64()), (0, Some("pass"), Some(0)), "{v}");
    assert_eq!((v["clock_qualified"].as_bool(), v["authority"].as_str()), (Some(true), Some("none")));
    assert!(text.starts_with("POSTURE EVALUATED: PASS\n"), "{text}");

    let meta = fs::symlink_metadata(&report_path).unwrap();
    assert!(meta.is_file() && meta.mode() & 0o7777 == 0o600 && meta.nlink() == 1);
    let clean_bytes = fs::read(&report_path).unwrap();
    let parsed_clean = PostureReport::parse(&clean_bytes).unwrap();
    assert_eq!(parsed_clean.schema, REPORT_SCHEMA);
    assert_eq!(parsed_clean.outcome, PackOutcome::Pass);
    assert_eq!(parsed_clean.evidence, EvidenceState::Fresh);
    assert!(parsed_clean.findings.is_empty());
    assert_eq!(parsed_clean.to_canonical_json().unwrap(), clean_bytes);
    assert_eq!(v["report_sha256"], sha256_hex(&clean_bytes).as_str());

    // 3. `--untrusted-clock` never grants exit 0: even on a clean snapshot it degrades to exit 3 and still writes report.
    let untrusted_json_args = args(&["--untrusted-clock", "--json"], &clean_paths);
    let (u_code, u_json) = run("posture-eval", &untrusted_json_args, &At(Some(NOW)));
    let u_val: Value = serde_json::from_str(&u_json).unwrap();
    assert_eq!((u_code, u_val["clock_qualified"].as_bool(), u_val["outcome"].as_str()), (3, Some(false), Some("pass")));
    let untrusted_txt_args = args(&["--untrusted-clock"], &clean_paths);
    let (u_code_txt, u_txt) = run("posture-eval", &untrusted_txt_args, &At(Some(NOW)));
    assert_eq!(u_code_txt, 3, "{u_txt}");
    assert!(u_txt.starts_with("POSTURE EVALUATED: DEGRADED (UNTRUSTED CLOCK)\n"), "{u_txt}");

    // Stale snapshot (> max_snapshot_age_secs, <= 2 * max_snapshot_age_secs): exit 3, writes canonical report.
    let (s_code, s_val, s_txt) = both("posture-eval", &clean_paths, Some(NOW + DAY));
    assert_eq!((s_code, s_val["evidence"].as_str(), s_val["outcome"].as_str()), (3, Some("stale"), Some("unknown")));
    assert!(s_txt.starts_with("POSTURE EVALUATED: UNKNOWN OR STALE\n"), "{s_txt}");
    assert_eq!(PostureReport::parse(&fs::read(&report_path).unwrap()).unwrap().evidence, EvidenceState::Stale);

    // Expired snapshot (> 2 * max_snapshot_age_secs): exit 3, writes canonical report.
    let (e_code, e_val, _) = both("posture-eval", &clean_paths, Some(NOW + 2 * DAY));
    assert_eq!((e_code, e_val["evidence"].as_str(), e_val["outcome"].as_str()), (3, Some("expired"), Some("unknown")));
    assert_eq!(PostureReport::parse(&fs::read(&report_path).unwrap()).unwrap().evidence, EvidenceState::Expired);

    // 4. Drift snapshot (config hash mismatch + SSH management port exposed on wildcard): exit 3, still writes canonical report!
    let mut drift_doc = posture_snapshot_clean();
    drift_doc = with(drift_doc, "/configs/0/sha256", json!("b".repeat(64)));
    drift_doc = with(drift_doc, "/listeners/0/address", json!("0.0.0.0"));
    let drift_snap = private_file(in_dir.join("snap-drift.json"), drift_doc.to_string().as_bytes());
    let drift_paths = [
        ("--pack", pack_path.as_path()),
        ("--snapshot", drift_snap.as_path()),
        ("--output", report_path.as_path()),
    ];
    let (code, v, text) = both("posture-eval", &drift_paths, Some(NOW));
    assert_eq!((code, v["outcome"].as_str()), (3, Some("violation")), "{v}");
    assert!(v["finding_count"].as_u64().unwrap() >= 2, "{v}");
    assert!(text.starts_with("POSTURE EVALUATED: VIOLATION\n") && text.contains("config_drift"), "{text}");

    let drift_bytes = fs::read(&report_path).unwrap();
    let parsed_drift = PostureReport::parse(&drift_bytes).unwrap();
    assert_eq!(parsed_drift.outcome, PackOutcome::Violation);
    assert_eq!(parsed_drift.to_canonical_json().unwrap(), drift_bytes);
    assert_ne!(drift_bytes, clean_bytes);

    // 5. Refusals (host mismatch, secret-bearing input, symlink, output == input) leave the last good report intact!
    let mismatch_doc = with(posture_snapshot_clean(), "/host_id", json!("other-host"));
    let mismatch_snap = private_file(in_dir.join("snap-mismatch.json"), mismatch_doc.to_string().as_bytes());
    let (r_code, r_val, _) = both(
        "posture-eval",
        &[("--pack", &pack_path), ("--snapshot", &mismatch_snap), ("--output", &report_path)],
        Some(NOW),
    );
    assert_eq!((r_code, r_val["reason"].as_str()), (2, Some("posture_pack_host_mismatch")));
    assert_eq!(fs::read(&report_path).unwrap(), drift_bytes);

    let secret_marker = "sk_live_syntheticfixture000000";
    let secret_doc = with(posture_pack_fixture(), "/pack_id", json!(secret_marker));
    let secret_pack = private_file(in_dir.join("pack-secret.json"), secret_doc.to_string().as_bytes());
    let (s_code, s_out) = run(
        "posture-eval",
        &args(&[], &[("--pack", &secret_pack), ("--snapshot", &clean_snap), ("--output", &report_path)]),
        &At(Some(NOW)),
    );
    assert_eq!(s_code, 2);
    assert!(s_out.contains("secret_bearing_input") && !s_out.contains(secret_marker), "{s_out}");

    let (o_code, o_val, _) = both(
        "posture-eval",
        &[("--pack", &pack_path), ("--snapshot", &clean_snap), ("--output", &pack_path)],
        Some(NOW),
    );
    assert_eq!((o_code, o_val["reason"].as_str()), (2, Some("posture_output_is_input")));

    let link_out = out_dir.join("link-report.json");
    symlink(&report_path, &link_out).unwrap();
    let (l_code, l_val, _) = both(
        "posture-eval",
        &[("--pack", &pack_path), ("--snapshot", &clean_snap), ("--output", &link_out)],
        Some(NOW),
    );
    assert_eq!((l_code, l_val["reason"].as_str()), (2, Some("symbolic_path_refused")));
}

// ---- intel-bundle ----

fn intel_bundle_input(published_at: i64) -> Value {
    json!({
        "schema": "spudguard.intel-bundle-input.v1",
        "metadata": {
            "feed_id": "brief-main",
            "source": "synthetic-source",
            "version": format!("v{published_at}"),
            "licence": "CC0-1.0",
            "terms_revision": "rev1",
            "attribution": null,
            "redistribution": "internal_only",
            "refresh_secs": 3600,
            "data_schema": "threat_brief_v1",
            "published_at": published_at,
            "max_age_secs": DAY,
            "provenance": {
                "retrieved_at": published_at,
                "method": "owner_manual",
                "origin": "offline/reviewed-drop",
                "retrieved_by": "spudctl-test"
            }
        },
        "records": [
            {
                "id": "TB-KEV-1",
                "class": "official_kev",
                "source": "synthetic-source",
                "cves": ["CVE-2099-0001"],
                "products": ["examplehttpd"],
                "services": ["http"],
                "port_classes": ["web"],
                "severity": "high",
                "summary": "Request parsing flaw."
            },
            {
                "id": "TB-EARLY-1",
                "class": "early_signal_unverified",
                "source": "synthetic-source",
                "cves": ["CVE-2099-0002"],
                "products": ["exampledb"],
                "services": [],
                "port_classes": ["database"],
                "summary": "Unconfirmed chatter on parser edge case."
            }
        ]
    })
}

#[test]
fn intel_bundle_writes_0600_pair_and_hot_reloads_through_spud_intel() {
    let d = Dir::new();
    let in_dir = private_dir(d.at("in"));
    let bundle_dir = private_dir(d.at("bundles"));
    let input_path = private_file(in_dir.join("brief.json"), intel_bundle_input(NOW - 60).to_string().as_bytes());

    let cmd_paths = [("--input", input_path.as_path()), ("--out-dir", bundle_dir.as_path())];
    let mut cmd = args(&["--name", "threat_brief-01"], &cmd_paths);
    let (code, text) = run("intel-bundle", &cmd, &At(Some(NOW)));
    assert_eq!(code, 0, "{text}");
    assert!(text.starts_with("INTEL BUNDLE WRITTEN: threat_brief-01\n"), "{text}");

    cmd.push("--json".into());
    let (code, raw_json) = run("intel-bundle", &cmd, &At(Some(NOW)));
    assert_eq!(code, 0, "{raw_json}");
    let summary: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!((summary["status"].as_str(), summary["authority"].as_str()), (Some("written"), Some("none")));
    assert_eq!(summary["records"], 2);

    let manifest_path = bundle_dir.join("threat_brief-01.manifest");
    let data_path = bundle_dir.join("threat_brief-01.data");
    for p in [&manifest_path, &data_path] {
        let m = fs::symlink_metadata(p).unwrap();
        assert!(m.is_file() && m.mode() & 0o7777 == 0o600 && m.nlink() == 1);
    }
    let m_bytes = fs::read(&manifest_path).unwrap();
    let d_bytes = fs::read(&data_path).unwrap();
    assert_eq!(summary["manifest_sha256"], sha256_hex(&m_bytes).as_str());
    assert_eq!(summary["data_sha256"], sha256_hex(&d_bytes).as_str());
    let parsed_manifest = FeedManifest::parse(&m_bytes).unwrap();
    assert_eq!(parsed_manifest.sha256, sha256_hex(&d_bytes).as_str());

    // Hot-reload verification via `spud_intel::ReloadableIntel`!
    let config = IntelConfig {
        enabled: true,
        feeds: vec![FeedAdmission {
            feed_id: "brief-main".into(),
            source: "synthetic-source".into(),
            licence: "CC0-1.0".into(),
            terms_revision: "rev1".into(),
            data_schema: FeedSchema::ThreatBriefV1,
            max_age_secs: (7 * DAY) as u64,
            max_bytes: 2 * 1024 * 1024,
            max_records: 4096,
            base_confidence: 80,
            review_receipt: "owner-review-01".into(),
        }],
    };
    let mut reloadable =
        ReloadableIntel::new(&config, vec![FeedFiles::beside("brief-main", &manifest_path)]).unwrap();
    let first = reloadable.maybe_reload(NOW);
    assert_eq!(first.authority, Authority::None);
    assert_eq!(
        first.feed("brief-main").unwrap().outcome,
        ReloadOutcome::Loaded { generation: 1, records: 2 }
    );
    let ctx = AlertContext::default().with_product_family("examplehttpd").unwrap();
    let hits = reloadable.engine().advisories(&ctx, NOW);
    assert_eq!((hits.hits.len(), hits.hits[0].record_id.as_str(), hits.authority), (1, "TB-KEV-1", Authority::None));

    // Write a newer revision (without the optional `schema` field, testing bare `metadata` + `records`)
    // and verify `ReloadableIntel::maybe_reload` hot-reloads generation 2!
    let mut v2 = intel_bundle_input(NOW + 120);
    v2.as_object_mut().unwrap().remove("schema");
    v2["records"].as_array_mut().unwrap().truncate(1);
    private_file(input_path.clone(), v2.to_string().as_bytes());
    let (code, _) = run("intel-bundle", &cmd, &At(Some(NOW + 120)));
    assert_eq!(code, 0);
    let second = reloadable.maybe_reload(NOW + 120);
    assert_eq!(
        second.feed("brief-main").unwrap().outcome,
        ReloadOutcome::Reloaded { generation: 2, records: 1 }
    );
}

#[test]
fn intel_bundle_refuses_bad_stems_symlinks_and_invalid_json_without_touching_existing_files() {
    let d = Dir::new();
    let in_dir = private_dir(d.at("in"));
    let bundle_dir = private_dir(d.at("bundles"));
    let input_path = private_file(in_dir.join("brief.json"), intel_bundle_input(NOW).to_string().as_bytes());

    let expect_refused = |stem: &str, in_p: &Path, out_p: &Path, reason: &str| {
        let cmd = args(&["--name", stem, "--json"], &[("--input", in_p), ("--out-dir", out_p)]);
        let (code, raw) = run("intel-bundle", &cmd, &At(Some(NOW)));
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!((code, v["status"].as_str(), v["reason"].as_str()), (2, Some("refused"), Some(reason)), "{stem}: {v}");
    };

    // Bad stems: traversal, slash, dot, leading hyphen/underscore, >64 chars.
    for bad_stem in ["../escape", "sub/dir", "has.dot", "-leading", "_leading", &"a".repeat(65)] {
        expect_refused(bad_stem, &input_path, &bundle_dir, "bad_bundle_path");
    }
    assert_eq!(fs::read_dir(&bundle_dir).unwrap().count(), 0);

    // Symlink input, symlink out-dir, 0755 out-dir.
    let in_link = in_dir.join("link.json");
    symlink(&input_path, &in_link).unwrap();
    expect_refused("brief", &in_link, &bundle_dir, "symbolic_path_refused");

    let out_link = d.at("bundles-link");
    symlink(&bundle_dir, &out_link).unwrap();
    expect_refused("brief", &input_path, &out_link, "symbolic_path_refused");

    let wide_dir = d.at("wide");
    fs::create_dir(&wide_dir).unwrap();
    mode(&wide_dir, 0o755);
    expect_refused("brief", &input_path, &wide_dir, "directory_permissions");

    // Invalid JSON, duplicate key, unsafe summary, unverified claim in early_signal_v1.
    let bad_json = private_file(in_dir.join("bad.json"), b"{\"metadata\":");
    expect_refused("brief", &bad_json, &bundle_dir, "invalid_json");

    let unsafe_doc = with(intel_bundle_input(NOW), "/records/0/summary", json!("Visit https://example.test/payload"));
    let unsafe_file = private_file(in_dir.join("unsafe.json"), unsafe_doc.to_string().as_bytes());
    expect_refused("brief", &unsafe_file, &bundle_dir, "unsafe_summary");

    let unverified_doc = with(intel_bundle_input(NOW), "/metadata/data_schema", json!("early_signal_v1"));
    let unverified_file = private_file(in_dir.join("unverified.json"), unverified_doc.to_string().as_bytes());
    expect_refused("brief", &unverified_file, &bundle_dir, "unverified_claim");

    assert_eq!(fs::read_dir(&bundle_dir).unwrap().count(), 0);
}

#[test]
fn backup_evidence_record_untrusted_clock_invalid_verify_and_failed_restore_summary() {
    let d = Dir::new();
    let (backup_dir, live_digest) = make_live_backup_dir(d.0.path(), "snap-001797297311-audit", NOW - 300, NOW - 240);
    let ev_dir = private_dir(d.at("evidence"));
    let out_file = ev_dir.join("ev.json");

    // 1. Untrusted clock writes null `written_at` and warns in text output.
    let base_args = args(
        &[
            "--target-id",
            "shadow-manager-1",
            "--vault-id",
            "local-disk",
            "--writable-by-target",
            "yes",
            "--shares-root-key",
            "yes",
            "--distinct-custody",
            "no",
        ],
        &[("--backup-dir", &backup_dir), ("--output", &out_file)],
    );
    let (code, text) = run("backup-evidence-record", &base_args, &At(None));
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("untrusted clock (null)"), "{text}");

    // 2. `--verified-independent yes` without verification (`--verified unknown`) is refused.
    let bad_ver = args(
        &[
            "--target-id",
            "shadow-manager-1",
            "--vault-id",
            "local-disk",
            "--writable-by-target",
            "no",
            "--shares-root-key",
            "no",
            "--distinct-custody",
            "yes",
            "--verified-independent",
            "yes",
            "--json",
        ],
        &[("--backup-dir", &backup_dir), ("--output", &out_file)],
    );
    let (v_code, v_out) = run("backup-evidence-record", &bad_ver, &At(Some(NOW)));
    assert_eq!(v_code, 2, "{v_out}");
    assert!(v_out.contains("invalid_verification_flag"), "{v_out}");

    // 3. Merging a failed restore record keeps `restore_attested: false` in summary.
    let failed_restore_doc = json!({
        "schema": "spudguard.backup-evidence.v1",
        "targets": [{
            "target": live_digest,
            "vaults": [{
                "vault": live_digest,
                "writable_by_target": "unknown",
                "shares_root_key": "unknown",
                "distinct_custody": "unknown"
            }],
            "points": [{
                "vault": live_digest,
                "archive": live_digest,
                "outcome": "unknown",
                "written_at": null,
                "hold": "unknown",
                "verification": null,
                "restore": {
                    "archive": live_digest,
                    "disposable": "yes",
                    "integrity": "passed",
                    "application": "failed",
                    "at": NOW - 100
                }
            }]
        }]
    });
    let parsed_fail = BackupEvidence::parse(failed_restore_doc.to_string().as_bytes()).unwrap();
    let fail_file = private_file(d.at("failed-restore.json"), spud_proto::canonical(&parsed_fail).unwrap().as_bytes());
    let merged_fail = args(
        &[
            "--target-id",
            "shadow-manager-1",
            "--vault-id",
            "offsite-vault",
            "--writable-by-target",
            "no",
            "--shares-root-key",
            "no",
            "--distinct-custody",
            "yes",
            "--json",
        ],
        &[
            ("--backup-dir", &backup_dir),
            ("--restore-evidence", &fail_file),
            ("--output", &out_file),
        ],
    );
    let (f_code, f_out) = run("backup-evidence-record", &merged_fail, &At(Some(NOW)));
    assert_eq!(f_code, 0, "{f_out}");
    let f_val: Value = serde_json::from_str(&f_out).unwrap();
    assert_eq!(f_val["restore_attested"], false, "{f_val}");
}
