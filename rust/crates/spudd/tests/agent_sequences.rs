//! Focused synthetic controls for offline ordered findings over exported agent-decisions JSONL.
#![forbid(unsafe_code)]
use spud_proto::digest;
use spudd::{
    agent_decide::{DECISION_SCHEMA, DecisionLine},
    agent_sequences,
};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

const DEV_A: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const DEV_B: &str = "2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";
const BASE_MS: i64 = 1_800_000_000_000;

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn decision(record: i64, device: &str, asset: &str, observed_ms: i64, rule_id: u32, rule_level: u8) -> DecisionLine {
    DecisionLine {
        schema: DECISION_SCHEMA.into(),
        record,
        device: device.into(),
        asset: asset.into(),
        mapped: true,
        event_id: Some(format!("evt-{record}")),
        observed_ms,
        decided_at: (observed_ms as f64 / 1000.0) + 1.0,
        mode: "shadow".into(),
        outcome: "would_be_case".into(),
        code: None,
        rule_id: Some(rule_id),
        rule_level: Some(rule_level),
        routine: false,
        late: false,
        admission: None,
        ahead: false,
        forced: false,
        named_by: Some("typed".into()),
        native_code: None,
        native_level: None,
        announcement: None,
        announcement_mismatch: None,
        announcement_reason: None,
        announcement_hash_status: None,
        announcement_completes: None,
        reviewed: None,
        fold_case: None,
        fold_role: None,
        fold_kind: None,
        fold_late_of: None,
        repeat_count: None,
        repeat_of_record: None,
        repeat_of_rule: None,
        repeat_of_level: None,
    }
}

fn gap_line(record: i64, device: &str, asset: &str, observed_ms: i64) -> DecisionLine {
    DecisionLine {
        outcome: "evidence_only".into(),
        code: Some("gap".into()),
        rule_id: None,
        rule_level: None,
        named_by: None,
        ..decision(record, device, asset, observed_ms, 0, 0)
    }
}

fn write_jsonl(path: &Path, lines: &[DecisionLine]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        out.extend(serde_json::to_vec(line).unwrap());
        out.push(b'\n');
    }
    fs::write(path, &out).unwrap();
    out
}

#[test]
fn out_of_order_export_matches_by_event_time_with_reusable_citations_and_no_raw_text() {
    let dir = private_dir();
    let input = dir.path().join("decisions.jsonl");
    let mut file_change = decision(10, DEV_A, "001", BASE_MS + 300_000, 550, 7);
    file_change.announcement = Some("announced".into());
    file_change.announcement_reason = Some("SECRET_OPERATOR_REASON_TEXT".into());
    file_change.event_id = Some("SECRET_EVENT_ID_TEXT".into());
    let mut succ = decision(11, DEV_A, "001", BASE_MS + 200_000, 5303, 3);
    succ.outcome = "routine".into();
    succ.routine = true;
    let fail2 = decision(12, DEV_A, "001", BASE_MS + 120_000, 100767, 10);
    let fail1 = decision(13, DEV_A, "001", BASE_MS + 100_000, 5401, 5);

    let raw = write_jsonl(&input, &[file_change, succ, fail2, fail1]);
    fs::set_permissions(&input, fs::Permissions::from_mode(0o400)).unwrap();
    let out_dir = dir.path().join("seq-out");

    let report = agent_sequences::run(&input, &out_dir).unwrap();
    assert_eq!(fs::read(&input).unwrap(), raw);
    assert_eq!(fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(out_dir.join(agent_sequences::OUTPUT_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(out_dir.join(agent_sequences::MARKER_FILE).is_file());

    assert_eq!(report.schema, agent_sequences::SCHEMA);
    assert_eq!(report.source_sha256, digest::sha256_hex(&raw).as_str());
    assert_eq!(report.scope.execution, "none");
    assert!(!report.scope.cases_created);
    assert!(!report.scope.actions_taken);
    assert_eq!(report.scope.model_calls, 0);
    assert!(!report.scope.live_event_timing_changed);
    assert!(!report.scope.persistence_claimed);
    assert!(!report.scope.input_authenticated);
    assert_eq!(report.counts.findings_reported, 1);

    let finding = &report.findings[0];
    assert_eq!(finding.rule_id, agent_sequences::RULE_ID);
    assert_eq!(finding.device, DEV_A);
    assert_eq!(finding.asset, "001");
    assert_eq!(finding.span_ms, 200_000);
    assert_eq!(finding.steps.iter().map(|s| s.record).collect::<Vec<_>>(), vec![13, 12, 11, 10]);
    assert_eq!(finding.steps.iter().map(|s| s.line_index).collect::<Vec<_>>(), vec![3, 2, 1, 0]);
    assert_eq!(finding.steps[2].outcome, "routine");
    assert!(finding.steps[2].routine);
    assert_eq!(finding.steps[3].announcement.as_deref(), Some("announced"));
    assert_eq!(finding.steps[3].event_id_sha256.as_deref(), Some(digest::sha256_hex(b"SECRET_EVENT_ID_TEXT").as_str()));

    let written = fs::read_to_string(out_dir.join(agent_sequences::OUTPUT_FILE)).unwrap();
    assert!(!written.contains("SECRET_OPERATOR_REASON_TEXT"));
    assert!(!written.contains("SECRET_EVENT_ID_TEXT"));
}

#[test]
fn corpus_rule_boundaries_ten_minute_window_and_device_isolation() {
    // Exact 600_000 ms window with same-ms step-1 pair and su/systemd corpus rules matches.
    let exact = [
        decision(1, DEV_A, "001", BASE_MS, 5301, 5),
        decision(2, DEV_A, "001", BASE_MS, 5302, 9),
        decision(3, DEV_A, "001", BASE_MS + 300_000, 5305, 4),
        decision(4, DEV_A, "001", BASE_MS + 600_000, 100766, 10),
    ];
    let report = agent_sequences::evaluate_bytes(&to_bytes(&exact)).unwrap();
    assert_eq!(report.counts.findings_reported, 1);
    assert_eq!(report.findings[0].span_ms, 600_000);

    // 600_001 ms exceeds the 10-minute window.
    let too_late = [
        decision(1, DEV_A, "001", BASE_MS, 5301, 5),
        decision(2, DEV_A, "001", BASE_MS + 1_000, 5302, 9),
        decision(3, DEV_A, "001", BASE_MS + 300_000, 5303, 3),
        decision(4, DEV_A, "001", BASE_MS + 600_001, 554, 5),
    ];
    assert_eq!(agent_sequences::evaluate_bytes(&to_bytes(&too_late)).unwrap().counts.findings_reported, 0);

    // Excluded rules: 5403 (sudo first-seen under 5400, not proven success), 5501 (generic PAM), 5716 (SSH fail).
    for bad_seq in [
        [
            decision(1, DEV_A, "001", BASE_MS, 5401, 5),
            decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
            decision(3, DEV_A, "001", BASE_MS + 2_000, 5403, 4),
            decision(4, DEV_A, "001", BASE_MS + 3_000, 550, 7),
        ],
        [
            decision(1, DEV_A, "001", BASE_MS, 5716, 5),
            decision(2, DEV_A, "001", BASE_MS + 1_000, 5716, 5),
            decision(3, DEV_A, "001", BASE_MS + 2_000, 5501, 3),
            decision(4, DEV_A, "001", BASE_MS + 3_000, 550, 7),
        ],
        // Wrong order: file change before privilege success.
        [
            decision(1, DEV_A, "001", BASE_MS, 5401, 5),
            decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
            decision(3, DEV_A, "001", BASE_MS + 2_000, 550, 7),
            decision(4, DEV_A, "001", BASE_MS + 3_000, 5303, 3),
        ],
        // Split across two devices.
        [
            decision(1, DEV_A, "001", BASE_MS, 5401, 5),
            decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
            decision(3, DEV_B, "002", BASE_MS + 2_000, 5303, 3),
            decision(4, DEV_B, "002", BASE_MS + 3_000, 550, 7),
        ],
    ] {
        assert_eq!(agent_sequences::evaluate_bytes(&to_bytes(&bad_seq)).unwrap().counts.findings_reported, 0);
    }
}

#[test]
fn cross_step_timestamp_ties_are_not_ordered_and_are_counted_honestly() {
    // Step 1/2 tie: fail2 and success share exact observed_ms -> no finding, counted as tie.
    let fail_succ_tie = [
        decision(1, DEV_A, "001", BASE_MS, 5401, 5),
        decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
        decision(3, DEV_A, "001", BASE_MS + 1_000, 5303, 3),
        decision(4, DEV_A, "001", BASE_MS + 2_000, 550, 7),
    ];
    let r1 = agent_sequences::evaluate_bytes(&to_bytes(&fail_succ_tie)).unwrap();
    assert_eq!(r1.counts.findings_reported, 0);
    assert_eq!(r1.exclusions.ambiguous_timestamp_ties, 1);

    // Step 2/3 tie: tied change is not promoted; a strictly later change still matches.
    let succ_change_tie = [
        decision(1, DEV_A, "001", BASE_MS, 5401, 5),
        decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
        decision(3, DEV_A, "001", BASE_MS + 2_000, 5303, 3),
        decision(4, DEV_A, "001", BASE_MS + 2_000, 550, 7),
        decision(5, DEV_A, "001", BASE_MS + 3_000, 553, 7),
    ];
    let r2 = agent_sequences::evaluate_bytes(&to_bytes(&succ_change_tie)).unwrap();
    assert_eq!(r2.exclusions.ambiguous_timestamp_ties, 1);
    assert_eq!(r2.counts.findings_reported, 1);
    assert_eq!(r2.findings[0].steps[3].record, 5);
}

#[test]
fn unmapped_gap_engine_gap_late_ahead_and_forced_records_are_excluded() {
    // Unmapped device is excluded completely.
    let mut unmapped = [
        decision(1, DEV_A, "90000001", BASE_MS, 5401, 5),
        decision(2, DEV_A, "90000001", BASE_MS + 1_000, 5401, 5),
        decision(3, DEV_A, "90000001", BASE_MS + 2_000, 5303, 3),
        decision(4, DEV_A, "90000001", BASE_MS + 3_000, 550, 7),
    ];
    for item in &mut unmapped {
        item.mapped = false;
    }
    let r_unmapped = agent_sequences::evaluate_bytes(&to_bytes(&unmapped)).unwrap();
    assert_eq!(r_unmapped.counts.findings_reported, 0);
    assert_eq!(r_unmapped.exclusions.unmapped_records, 4);

    // Sensor gap blocks spanning sequence, while a later gap-free sequence matches with device_had_gaps=true.
    let with_gap = [
        decision(1, DEV_A, "001", BASE_MS, 5401, 5),
        decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
        gap_line(3, DEV_A, "001", BASE_MS + 2_000),
        decision(4, DEV_A, "001", BASE_MS + 3_000, 5303, 3),
        decision(5, DEV_A, "001", BASE_MS + 4_000, 550, 7),
        decision(6, DEV_A, "001", BASE_MS + 10_000, 5401, 5),
        decision(7, DEV_A, "001", BASE_MS + 11_000, 5401, 5),
        decision(8, DEV_A, "001", BASE_MS + 12_000, 5303, 3),
        decision(9, DEV_A, "001", BASE_MS + 13_000, 550, 7),
    ];
    let r_gap = agent_sequences::evaluate_bytes(&to_bytes(&with_gap)).unwrap();
    assert_eq!(r_gap.exclusions.gap_records, 1);
    assert_eq!(r_gap.exclusions.devices_with_gaps, 1);
    assert_eq!(r_gap.counts.findings_reported, 1);
    assert!(r_gap.findings[0].device_had_gaps);
    assert_eq!(r_gap.findings[0].steps[0].record, 6);

    // Engine coverage gap (`no_match` with error code) also splits the timeline.
    let engine_gap = DecisionLine {
        outcome: "no_match".into(),
        code: Some("boundary".into()),
        rule_id: None,
        rule_level: None,
        named_by: None,
        ..decision(3, DEV_A, "001", BASE_MS + 2_000, 0, 0)
    };
    let with_engine_gap = [
        decision(1, DEV_A, "001", BASE_MS, 5401, 5),
        decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
        engine_gap,
        decision(4, DEV_A, "001", BASE_MS + 3_000, 5303, 3),
        decision(5, DEV_A, "001", BASE_MS + 4_000, 550, 7),
    ];
    let r_eg = agent_sequences::evaluate_bytes(&to_bytes(&with_engine_gap)).unwrap();
    assert_eq!(r_eg.exclusions.engine_gap_records, 1);
    assert_eq!(r_eg.counts.findings_reported, 0);

    // Late, ahead, and forced records are excluded and counted individually.
    for (flag_name, mutate) in [
        ("late", (|d: &mut DecisionLine| d.late = true) as fn(&mut DecisionLine)),
        ("ahead", (|d: &mut DecisionLine| d.ahead = true) as fn(&mut DecisionLine)),
        ("forced", (|d: &mut DecisionLine| d.forced = true) as fn(&mut DecisionLine)),
    ] {
        let mut seq = [
            decision(1, DEV_A, "001", BASE_MS, 5401, 5),
            decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
            decision(3, DEV_A, "001", BASE_MS + 2_000, 5303, 3),
            decision(4, DEV_A, "001", BASE_MS + 3_000, 550, 7),
        ];
        mutate(&mut seq[1]);
        let r = agent_sequences::evaluate_bytes(&to_bytes(&seq)).unwrap();
        assert_eq!(r.counts.findings_reported, 0, "{flag_name}");
        assert_eq!(r.exclusions.timing_excluded_records, 1, "{flag_name}");
    }
}

#[test]
fn strict_parser_duplicate_records_and_unsafe_paths_are_refused() {
    // Duplicate record ID cannot satisfy min_count=2.
    let dup = [decision(7, DEV_A, "001", BASE_MS, 5401, 5), decision(7, DEV_A, "001", BASE_MS + 1_000, 5401, 5)];
    assert_eq!(
        agent_sequences::evaluate_bytes(&to_bytes(&dup)).unwrap_err().code(),
        "agent_sequences_duplicate_record"
    );

    // Non-positive record ID is refused.
    let zero = [decision(0, DEV_A, "001", BASE_MS, 5401, 5)];
    assert_eq!(
        agent_sequences::evaluate_bytes(&to_bytes(&zero)).unwrap_err().code(),
        "agent_sequences_invalid_record_id"
    );

    // Duplicate JSON key is rejected before serde decode.
    let line = serde_json::to_string(&decision(1, DEV_A, "001", BASE_MS, 5401, 5)).unwrap();
    let dup_key = line.replacen("\"late\":false", "\"late\":false,\"late\":false", 1);
    assert_eq!(agent_sequences::evaluate_bytes(dup_key.as_bytes()).unwrap_err().code(), "duplicate_json_key");

    // Unknown field is rejected by strict DecisionLine parser.
    let extra = line.replacen("\"late\":false", "\"late\":false,\"extra\":1", 1);
    assert_eq!(agent_sequences::evaluate_bytes(extra.as_bytes()).unwrap_err().code(), "agent_decision_line_invalid");

    // Unsafe output and non-regular/SQLite/hardlinked inputs are refused.
    let dir = private_dir();
    let input = dir.path().join("ok.jsonl");
    write_jsonl(&input, &[]);
    assert!(agent_sequences::run(&input, Path::new("/var/lib/spudguard/seq")).is_err());
    assert!(agent_sequences::run(&input, Path::new("relative-seq")).is_err());

    let state_parent = dir.path().join("shadow-parent");
    fs::create_dir(&state_parent).unwrap();
    fs::set_permissions(&state_parent, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(state_parent.join("SHADOW-LIVE"), b"marker").unwrap();
    assert_eq!(
        agent_sequences::run(&input, &state_parent.join("out")).unwrap_err().code(),
        "agent_sequences_state_dir_refused"
    );

    let existing = dir.path().join("existing");
    fs::create_dir(&existing).unwrap();
    assert_eq!(agent_sequences::run(&input, &existing).unwrap_err().code(), "agent_sequences_output_exists");

    let link = dir.path().join("link.jsonl");
    std::os::unix::fs::symlink(&input, &link).unwrap();
    assert!(agent_sequences::run(&link, &dir.path().join("out-link")).is_err());

    let sqlite = dir.path().join("db.jsonl");
    fs::write(&sqlite, b"SQLite format 3\0").unwrap();
    assert_eq!(
        agent_sequences::run(&sqlite, &dir.path().join("out-sqlite")).unwrap_err().code(),
        "agent_sequences_input_refused"
    );
}

#[test]
fn cli_keeps_paths_and_raw_event_identifiers_out_of_stdout() {
    let dir = private_dir();
    let input = dir.path().join("cli-input.jsonl");
    let mut c = decision(4, DEV_A, "001", BASE_MS + 3_000, 550, 7);
    c.event_id = Some("CLI_SECRET_EVENT_ID".into());
    write_jsonl(
        &input,
        &[
            decision(1, DEV_A, "001", BASE_MS, 5401, 5),
            decision(2, DEV_A, "001", BASE_MS + 1_000, 5401, 5),
            decision(3, DEV_A, "001", BASE_MS + 2_000, 5303, 3),
            c,
        ],
    );
    let out_dir = dir.path().join("cli-out");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_spudd"))
        .env_clear()
        .args(["agent-sequences", "--input"])
        .arg(&input)
        .arg("--output")
        .arg(&out_dir)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("spudd: agent_sequences_written"));
    assert!(stdout.contains("execution=none cases_created=false actions_taken=false"));
    assert!(stdout.contains("findings=1 omitted=0 truncated=false"));
    assert!(!stdout.contains(DEV_A));
    assert!(!stdout.contains("CLI_SECRET_EVENT_ID"));
    assert!(!stdout.contains(out_dir.to_str().unwrap()));
    assert!(!stdout.contains(input.to_str().unwrap()));
}

#[test]
fn repeated_observations_and_mapping_changes_cannot_create_a_chain() {
    let first = decision(1, DEV_A, "001", BASE_MS, 5401, 5);
    let copied = DecisionLine { record: 9, ..first.clone() };
    let second = decision(2, DEV_A, "001", BASE_MS + 100, 5401, 5);
    let success = decision(3, DEV_A, "001", BASE_MS + 1000, 5303, 3);
    let change = decision(4, DEV_A, "001", BASE_MS + 2000, 550, 7);
    let evaluate = |prefix: &[DecisionLine]| {
        let mut lines = prefix.to_vec();
        lines.extend([success.clone(), change.clone()]);
        agent_sequences::evaluate_bytes(&to_bytes(&lines))
    };
    let single = evaluate(&[first.clone(), copied.clone()]).unwrap();
    assert_eq!(single.counts.findings_total, 0);
    assert_eq!(single.exclusions.repeated_observations, 1);
    let shuffled = evaluate(&[copied.clone(), second.clone(), first.clone()]).unwrap();
    assert_eq!(shuffled.findings[0].steps[0].record, 1);
    assert_eq!(shuffled.findings[0].steps[1].record, 2);
    let repeated_content = DecisionLine { observed_ms: BASE_MS + 100, ..copied.clone() };
    assert_eq!(evaluate(&[first.clone(), repeated_content]).unwrap().counts.findings_total, 0);
    let contradictory = DecisionLine { rule_id: Some(5303), ..copied };
    assert_eq!(
        evaluate(&[first.clone(), contradictory]).unwrap_err().code(),
        "agent_sequences_conflicting_observation"
    );
    let declared_duplicate = DecisionLine { admission: Some("duplicate".into()), ..second.clone() };
    assert_eq!(evaluate(&[first.clone(), declared_duplicate]).unwrap().counts.findings_total, 0);
    let remapped = DecisionLine { asset: "002".into(), ..second.clone() };
    assert_eq!(evaluate(&[first.clone(), remapped]).unwrap_err().code(), "agent_sequences_device_mapping_changed");
    let rotated = DecisionLine { device: DEV_B.into(), ..second.clone() };
    assert_eq!(evaluate(&[first.clone(), rotated]).unwrap_err().code(), "agent_sequences_asset_key_changed");
    let gap = DecisionLine { mapped: false, ..gap_line(10, DEV_A, "90000001", BASE_MS + 50) };
    assert_eq!(evaluate(&[first, gap, second]).unwrap().counts.findings_total, 0);
}

#[test]
fn generic_sudo_command_records_do_not_establish_success() {
    for rule in [5402, 5407] {
        let lines = [
            decision(1, DEV_A, "001", BASE_MS, 5301, 5),
            decision(2, DEV_A, "001", BASE_MS + 100, 5401, 5),
            decision(3, DEV_A, "001", BASE_MS + 200, rule, 3),
            decision(4, DEV_A, "001", BASE_MS + 300, 550, 7),
        ];
        assert_eq!(agent_sequences::evaluate_bytes(&to_bytes(&lines)).unwrap().counts.findings_total, 0);
    }
}

#[test]
fn a_second_success_does_not_replace_the_first_and_uncited_failures_can_start_another_sequence() {
    // Fail, fail, su success, another su success, fail, fail, change, su success, change.
    let rules = [(5401, 5), (5301, 5), (5303, 3), (5304, 3), (5401, 5), (5302, 9), (553, 7), (5303, 3), (554, 5)];
    let lines: Vec<_> = rules
        .into_iter()
        .enumerate()
        .map(|(i, (rule, level))| {
            let record = i as i64 + 1;
            decision(record, DEV_A, "001", BASE_MS + record * 100, rule, level)
        })
        .collect();
    let report = agent_sequences::evaluate_bytes(&to_bytes(&lines)).unwrap();
    let citations: Vec<Vec<i64>> =
        report.findings.iter().map(|finding| finding.steps.iter().map(|s| s.record).collect()).collect();
    assert_eq!(citations, [vec![1, 2, 3, 7], vec![5, 6, 8, 9]]);
}

fn to_bytes(lines: &[DecisionLine]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in lines {
        out.extend(serde_json::to_vec(line).unwrap());
        out.push(b'\n');
    }
    out
}
