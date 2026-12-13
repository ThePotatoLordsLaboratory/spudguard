//! Proposed controls for opt-in offline replay explanations. Synthetic example data only.
#![forbid(unsafe_code)]
use spud_proto::{digest, types::Timestamp};
use spudd::{replay_explain, shadow};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn make_diff(ch: &str, field: &str, rust: serde_json::Value, python: serde_json::Value) -> shadow::Difference {
    shadow::Difference { source_digest: ch.repeat(64), field: field.into(), rust, python }
}

fn run_shadow_fixture(root: &Path) -> (PathBuf, shadow::Report) {
    let input = root.join("input");
    fs::create_dir(&input).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/shadow");
    for name in ["alerts.json", "python.jsonl"] {
        fs::copy(source.join(name), input.join(name)).unwrap();
    }
    let out = root.join("shadow");
    let now = Timestamp::from_secs(1800000300).unwrap();
    let report = shadow::run(&input, &out, None, SITE.collector_id(), &SITE, now).unwrap();
    (out.join("report.json"), report)
}

fn write_synthetic_report(path: &Path, parity_checked: bool, differences: &[shadow::Difference]) -> String {
    let payload = serde_json::json!({
        "schema": "spudguard.shadow.v1",
        "parity_checked": parity_checked,
        "differences": differences,
    });
    let bytes = spud_proto::canonical::to_vec_serialize(&payload).unwrap();
    fs::write(path, &bytes).unwrap();
    digest::sha256_hex(&bytes).as_str().to_owned()
}

#[test]
fn default_without_annotations_keeps_all_differences_unknown_and_preserves_report() {
    let dir = private_dir();
    let (report_path, report) = run_shadow_fixture(dir.path());
    let original = fs::read(&report_path).unwrap();
    fs::set_permissions(&report_path, fs::Permissions::from_mode(0o400)).unwrap();

    let explain_out = dir.path().join("explain");
    let sidecar = replay_explain::run(&report_path, None, &explain_out).unwrap();

    assert_eq!(fs::read(&report_path).unwrap(), original);
    assert_eq!(fs::metadata(&report_path).unwrap().permissions().mode() & 0o777, 0o400);
    assert_eq!(fs::metadata(&explain_out).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(explain_out.join(replay_explain::SIDECAR_FILE)).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(explain_out.join(replay_explain::MARKER_FILE).is_file());
    assert_eq!(sidecar.source_report_sha256, digest::sha256_hex(&original).as_str());
    assert_eq!(sidecar.annotations_sha256, None);
    assert!(sidecar.parity_checked);
    assert_eq!(sidecar.comparison_status, "checked_with_differences");
    assert_eq!(sidecar.comparison_status_provenance, "source_report_assertion");
    assert!(!sidecar.comparison_executed);
    assert!(!sidecar.source_authenticated);
    assert_eq!(sidecar.execution, "none");
    assert!(sidecar.raw_differences_unchanged);
    assert_eq!(sidecar.counts.total_differences, report.differences.len());
    assert_eq!(sidecar.counts.unresolved_differences, report.differences.len());
    assert_eq!(sidecar.counts.unknown_differences, report.differences.len());
    assert_eq!(sidecar.counts.annotated_unverified_differences, 0);
    assert!(sidecar.explanations.iter().all(|e| {
        e.provenance == "derived"
            && e.rule_id == "unknown"
            && e.status == "unresolved"
            && e.explanation.is_none()
            && e.evidence_sha256.is_none()
    }));
}

#[test]
fn unchecked_empty_report_never_looks_like_parity() {
    let dir = private_dir();
    let report_path = dir.path().join("unchecked-report.json");
    let report_sha = write_synthetic_report(&report_path, false, &[]);

    let sidecar = replay_explain::run(&report_path, None, &dir.path().join("explain-unchecked")).unwrap();
    assert!(!sidecar.parity_checked);
    assert_eq!(sidecar.comparison_status, "not_checked");
    assert_eq!(sidecar.counts.total_differences, 0);
    assert_eq!(sidecar.counts.unresolved_differences, 0);

    let ann = dir.path().join("ann.json");
    fs::write(
        &ann,
        serde_json::json!({
            "schema": "spudguard.replay-annotations.v1",
            "source_report_sha256": report_sha,
            "annotations": [{
                "difference_index": 0,
                "difference_sha256": "a".repeat(64),
                "explanation": "Should fail against unchecked report"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let err = replay_explain::run(&report_path, Some(&ann), &dir.path().join("explain-refused")).unwrap_err();
    assert_eq!(err.code(), "replay_explain_annotations_unchecked_report");
}

#[test]
fn annotations_bind_index_and_digest_keep_duplicates_distinct_and_never_reduce_unresolved() {
    let dir = private_dir();
    let d0 = make_diff("a", "rule_ids", serde_json::json!(["5403"]), serde_json::json!(["5402"]));
    let d1 = make_diff("a", "rule_ids", serde_json::json!(["5403"]), serde_json::json!(["5402"]));
    let d2 = make_diff("b", "severity", serde_json::json!("high"), serde_json::json!("medium"));
    let dup_sha = replay_explain::difference_digest(&d0).unwrap();
    let report_path = dir.path().join("report.json");
    let report_sha = write_synthetic_report(&report_path, true, &[d0, d1, d2]);
    let evidence_sha = "c".repeat(64);
    let ann_path = dir.path().join("annotations.json");
    fs::write(
        &ann_path,
        serde_json::json!({
            "schema": "spudguard.replay-annotations.v1",
            "source_report_sha256": report_sha,
            "annotations": [{
                "difference_index": 0,
                "difference_sha256": dup_sha,
                "explanation": "First-seen cold-start hypothesis under review.",
                "evidence_sha256": evidence_sha,
            }]
        })
        .to_string(),
    )
    .unwrap();

    let sidecar = replay_explain::run(&report_path, Some(&ann_path), &dir.path().join("explain")).unwrap();
    assert_eq!(sidecar.counts.total_differences, 3);
    assert_eq!(sidecar.counts.unresolved_differences, 3);
    assert_eq!(sidecar.counts.annotated_unverified_differences, 1);
    assert_eq!(sidecar.counts.unknown_differences, 2);
    assert_eq!(sidecar.explanations[0].status, "annotated_unverified");
    assert_eq!(sidecar.explanations[0].rule_id, "operator_annotation_unverified");
    assert_eq!(sidecar.explanations[0].evidence_sha256.as_deref(), Some(evidence_sha.as_str()));
    // Identical duplicate occurrence at index 1 stays distinct and unannotated.
    assert_eq!(sidecar.explanations[1].difference_sha256, dup_sha);
    assert_eq!(sidecar.explanations[1].status, "unresolved");
    assert_eq!(sidecar.explanations[1].rule_id, "unknown");
    assert_eq!(sidecar.explanations[2].status, "unresolved");
}

#[test]
fn stale_orphan_duplicate_empty_and_extra_field_annotations_are_refused() {
    let dir = private_dir();
    let diff = make_diff("d", "rule_ids", serde_json::json!(["5403"]), serde_json::json!(["5402"]));
    let diff_sha = replay_explain::difference_digest(&diff).unwrap();
    let report_path = dir.path().join("report.json");
    let report_sha = write_synthetic_report(&report_path, true, &[diff]);
    let cases = [
        ("stale", serde_json::json!({"schema":"spudguard.replay-annotations.v1","source_report_sha256":"0".repeat(64),"annotations":[]}).to_string(), "replay_explain_report_digest_mismatch"),
        ("wrong_diff", serde_json::json!({"schema":"spudguard.replay-annotations.v1","source_report_sha256":report_sha,"annotations":[{"difference_index":0,"difference_sha256":"0".repeat(64),"explanation":"x"}]}).to_string(), "replay_explain_difference_digest_mismatch"),
        ("out_of_range", serde_json::json!({"schema":"spudguard.replay-annotations.v1","source_report_sha256":report_sha,"annotations":[{"difference_index":1,"difference_sha256":diff_sha,"explanation":"x"}]}).to_string(), "replay_explain_selector_out_of_range"),
        ("duplicate", serde_json::json!({"schema":"spudguard.replay-annotations.v1","source_report_sha256":report_sha,"annotations":[{"difference_index":0,"difference_sha256":diff_sha,"explanation":"a"},{"difference_index":0,"difference_sha256":diff_sha,"explanation":"b"}]}).to_string(), "replay_explain_duplicate_selector"),
        ("empty", serde_json::json!({"schema":"spudguard.replay-annotations.v1","source_report_sha256":report_sha,"annotations":[{"difference_index":0,"difference_sha256":diff_sha,"explanation":"   "}]}).to_string(), "replay_explain_explanation_empty"),
        ("bad_ev", serde_json::json!({"schema":"spudguard.replay-annotations.v1","source_report_sha256":report_sha,"annotations":[{"difference_index":0,"difference_sha256":diff_sha,"explanation":"x","evidence_sha256":"not-hex"}]}).to_string(), "invalid_hash"),
        ("dup_key", format!("{{\"schema\":\"spudguard.replay-annotations.v1\",\"schema\":\"spudguard.replay-annotations.v1\",\"source_report_sha256\":\"{report_sha}\",\"annotations\":[]}}"), "duplicate_json_key"),
    ];
    for (name, body, expected) in cases {
        let ann = dir.path().join(format!("{name}.json"));
        fs::write(&ann, body).unwrap();
        let err = replay_explain::run(&report_path, Some(&ann), &dir.path().join(format!("out-{name}"))).unwrap_err();
        assert_eq!(err.code(), expected, "{name}");
    }
    let extra = dir.path().join("extra.json");
    fs::write(&extra, serde_json::json!({"schema":"spudguard.replay-annotations.v1","source_report_sha256":report_sha,"annotations":[{"difference_index":0,"difference_sha256":diff_sha,"explanation":"x","status":"passed"}]}).to_string()).unwrap();
    assert!(replay_explain::run(&report_path, Some(&extra), &dir.path().join("out-extra")).is_err());
}

#[test]
fn unsafe_paths_output_reuse_markers_and_non_regular_inputs_are_refused() {
    let dir = private_dir();
    let report_path = dir.path().join("report.json");
    write_synthetic_report(&report_path, true, &[]);

    assert!(replay_explain::run(&report_path, None, Path::new("/var/lib/spudguard/explain")).is_err());
    assert!(replay_explain::run(&report_path, None, Path::new("relative-explain")).is_err());

    let wide_parent = dir.path().join("wide");
    fs::create_dir(&wide_parent).unwrap();
    fs::set_permissions(&wide_parent, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(replay_explain::run(&report_path, None, &wide_parent.join("explain")).is_err());

    let state_parent = dir.path().join("marked");
    fs::create_dir(&state_parent).unwrap();
    fs::set_permissions(&state_parent, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(state_parent.join("OFFLINE-ONLY"), b"marker").unwrap();
    assert_eq!(
        replay_explain::run(&report_path, None, &state_parent.join("explain")).unwrap_err().code(),
        "replay_explain_state_dir_refused"
    );
    fs::rename(state_parent.join("OFFLINE-ONLY"), state_parent.join(spudd::agent_sequences::MARKER_FILE)).unwrap();
    assert_eq!(
        replay_explain::run(&report_path, None, &state_parent.join("explain")).unwrap_err().code(),
        "replay_explain_state_dir_refused"
    );

    let existing = dir.path().join("existing");
    fs::create_dir(&existing).unwrap();
    fs::write(existing.join("sentinel"), b"keep").unwrap();
    assert_eq!(
        replay_explain::run(&report_path, None, &existing).unwrap_err().code(),
        "replay_explain_output_exists"
    );
    assert_eq!(fs::read(existing.join("sentinel")).unwrap(), b"keep");

    let link = dir.path().join("report-link.json");
    std::os::unix::fs::symlink(&report_path, &link).unwrap();
    assert!(replay_explain::run(&link, None, &dir.path().join("out-link")).is_err());

    let sqlite = dir.path().join("sqlite.json");
    fs::write(&sqlite, b"SQLite format 3\0").unwrap();
    assert_eq!(
        replay_explain::run(&sqlite, None, &dir.path().join("out-sqlite")).unwrap_err().code(),
        "replay_explain_input_refused"
    );

    let hardlinked = dir.path().join("report-hardlink.json");
    fs::hard_link(&report_path, &hardlinked).unwrap();
    assert_eq!(
        replay_explain::run(&hardlinked, None, &dir.path().join("out-hardlink")).unwrap_err().code(),
        "replay_explain_input_refused"
    );
}

#[test]
fn cli_prints_only_static_status_and_counts_and_module_has_no_live_capabilities() {
    let dir = private_dir();
    let diff = make_diff("e", "rule_ids", serde_json::json!(["SECRET_VALUE_TOKEN"]), serde_json::json!(["5402"]));
    let diff_sha = replay_explain::difference_digest(&diff).unwrap();
    let report_path = dir.path().join("report.json");
    let report_sha = write_synthetic_report(&report_path, true, &[diff]);
    let ann_path = dir.path().join("annotations.json");
    fs::write(
        &ann_path,
        serde_json::json!({
            "schema": "spudguard.replay-annotations.v1",
            "source_report_sha256": report_sha,
            "annotations": [{
                "difference_index": 0,
                "difference_sha256": diff_sha,
                "explanation": "PRIVATE_OPERATOR_NOTE_DO_NOT_ECHO"
            }]
        })
        .to_string(),
    )
    .unwrap();
    let out_dir = dir.path().join("cli-explain");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_spudd"))
        .env_clear()
        .args(["replay-explain", "--report"])
        .arg(&report_path)
        .arg("--annotations")
        .arg(&ann_path)
        .arg("--output")
        .arg(&out_dir)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("comparison_status=checked_with_differences"));
    assert!(stdout.contains("differences=1 unresolved=1 annotated_unverified=1 unknown=0"));
    assert!(!stdout.contains("SECRET_VALUE_TOKEN"));
    assert!(!stdout.contains("PRIVATE_OPERATOR_NOTE_DO_NOT_ECHO"));
    assert!(!stdout.contains(&"e".repeat(16)));
    assert!(!stdout.contains(out_dir.to_str().unwrap()));

    let source = include_str!("../src/replay_explain.rs");
    for forbidden in ["spud_ai::", "spud_detect::", "spud_notify::", "spud_response::", "spud_execd::", "tokio::", "std::net::"] {
        assert!(!source.contains(forbidden), "unexpected live capability: {forbidden}");
    }
}
