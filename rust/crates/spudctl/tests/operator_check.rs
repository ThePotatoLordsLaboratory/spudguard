//! The operator checks at the real entry point. What a host's clock and protected list make of
//! a good input is tested beside the code; here every input is refused or held on any host.
#![forbid(unsafe_code)]
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn directory() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn put(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    spud_store::fs::write_private_file_atomic(&path, bytes).unwrap();
    path
}
fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_spudctl")).env_clear().args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn readiness_check_refuses_a_lapsed_proposal_and_records_the_refusal() {
    let d = directory();
    let unknown = json!({"status":"unknown","evidence":null});
    let path = json!({"health":unknown,"shares_fate_with_target":"not_supplied","independence":unknown});
    let guard = json!({"present":"not_supplied","observation":unknown});
    let input = json!({
        "schema":"spudguard.readiness-input.v1",
        "proposal":{"case_id":format!("evt-{}", "a".repeat(64)),"digest":"b".repeat(64),"created_at_secs":1_000,"not_after_secs":2_000},
        "action":"isolate_guest","target":{"name":"example-guest","ipv4":[]},
        "management":{"console":path,"break_glass":path},
        "telemetry":{"manager":unknown,"sensor":unknown,"witness":unknown,"time_sync":unknown,"clock_offset_secs":null},
        "recovery":{"rollback":guard,"lease_expiry":guard,"qualification":unknown,"evidence_custody":unknown},
        "protected":{"target_protected":"not_supplied","inventory":{"state":"unknown","evidence":null,"dependents":[]},
            "co_residency":{"coupled_to_protected_coresident":"not_supplied","coupled_to_host_service":"not_supplied","observation":unknown}}
    });
    let input = put(d.path(), "in.json", input.to_string().as_bytes());
    let snapshot = d.path().join("out.json");
    // The longest command line it takes.
    let (code, out, err) = run(&[
        "readiness-check",
        "--input",
        input.to_str().unwrap(),
        "--json",
        "--output-snapshot",
        snapshot.to_str().unwrap(),
    ]);
    assert_eq!((code, err.as_str()), (4, ""));
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((&v["verdict"], &v["requires_owner_signature"]), (&json!("refuse"), &json!(true)));
    assert_eq!(fs::read_to_string(&snapshot).unwrap(), out.trim_end());
    assert_eq!(fs::metadata(&snapshot).unwrap().permissions().mode() & 0o7777, 0o600);
    let (code, out, _) = run(&["readiness-check", "--input", input.to_str().unwrap()]);
    assert_eq!(code, 4);
    assert!(out.starts_with("READINESS: REFUSE\n") && out.contains("nothing was signed, approved or executed"));
}

#[test]
fn recovery_check_is_never_zero_for_a_contained_host() {
    let d = directory();
    let input = json!({
        "schema":"spudguard.recovery-input.v1","case_id":format!("evt-{}", "a".repeat(64)),"proposal":null,
        "incident_classes":["unclassified"],"contained_since":1_000,"containment":{"state":"contained"},
        "fix_applied":null,"service_health":null,"baseline":null,"sensor_ack":null,"blocking_tasks":null,
        "credentials":{"example-account":{"state":"unknown"}}
    });
    let input = put(d.path(), "in.json", input.to_string().as_bytes());
    let (code, out, err) = run(&["recovery-check", "--json", "--input", input.to_str().unwrap()]);
    assert_eq!((code, err.as_str()), (3, ""));
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((&v["status"], &v["fully_recovered"]), (&json!("containment_active"), &json!(false)));
    let (code, out, _) = run(&["recovery-check", "--input", input.to_str().unwrap()]);
    assert_eq!(code, 3);
    assert!(out.starts_with("RECOVERY: NOT RECOVERED - CONTAINMENT ACTIVE\n"));
}

#[test]
fn canary_check_accepts_a_safe_section_and_refuses_a_wildcard_bind() {
    let d = directory();
    let config = |bind: &str| {
        let text = format!(
            "state_dir = \"/var/lib/example\"\ndevice = \"{}\"\nepoch = 1\npolicy_digest = \"{}\"\n[[sources]]\nid = \"t\"\nkind = \"tail\"\npath = \"/var/log/example\"\nexpected_uid = 0\n[canary]\nenabled = true\n[[canary.decoys]]\nid = \"port-1\"\nlabel = \"old_admin\"\nbind = \"{bind}\"\n",
            "01".repeat(32),
            "02".repeat(32)
        );
        put(d.path(), "agent.toml", text.as_bytes())
    };
    let (code, out, _) = run(&["canary-check", "--config", config("127.0.0.1:8022").to_str().unwrap(), "--json"]);
    assert_eq!(code, 0);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["canary"], "enabled");
    let (code, out, _) = run(&["canary-check", "--config", config("0.0.0.0:8022").to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(out.contains("canary_decoy_bind") && out.contains("never a wildcard, public or link-local address"));
}

/// The longest command line it takes is this, with the input and the snapshot named.
fn backup_posture(input: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["backup-posture-check", "--input", input.to_str().unwrap()];
    args.extend(["--max-backup-age-secs", "3600", "--max-verify-age-secs", "3600", "--max-restore-age-secs", "3600"]);
    args.extend(extra);
    run(&args)
}
fn backup_evidence(at: u64, own_root_key: bool) -> Value {
    let (vault, archive) = ("a".repeat(64), "b".repeat(64));
    let (yes, no) = if own_root_key { ("yes", "no") } else { ("no", "yes") };
    json!({"schema":"spudguard.backup-evidence.v1","targets":[{
        "target":"c".repeat(64),
        "vaults":[{"vault":vault,"writable_by_target":yes,"shares_root_key":yes,"distinct_custody":no}],
        "points":[{"vault":vault,"archive":archive,"outcome":"passed","written_at":at,"hold":"held",
            "verification":{"archive":archive,"independent":"yes","outcome":"passed","at":at},
            "restore":{"archive":archive,"disposable":"yes","integrity":"passed","application":"passed","at":at}}]
    }]})
}

#[test]
fn backup_posture_check_shows_both_answers_and_trusts_only_the_hosts_clock() {
    let d = directory();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for (own, qualified, domain) in [(true, 4, "same_root_key_domain"), (false, 0, "independent_custody")] {
        let input = put(d.path(), "in.json", backup_evidence(now - 60, own).to_string().as_bytes());
        let (code, out, err) = backup_posture(&input, &["--json"]);
        let v: Value = serde_json::from_str(&out).unwrap();
        // This host may or may not have the time-sync marker.
        let (want, state) = match v["clock_qualified"].as_bool().unwrap() {
            true => (qualified, "disposable_restore_proven"),
            false => (3, "unknown"),
        };
        assert_eq!((code, err.as_str()), (want, ""), "{v}");
        assert_eq!((&v["overall_state"], &v["overall_trust_domain"]), (&json!(state), &json!(domain)));
        let (code, out, _) = backup_posture(&input, &[]);
        assert_eq!(code, want);
        assert!(out.contains(&format!("overall_state: {state} | overall_trust_domain: {domain}\n")), "{out}");
        assert_eq!(out.contains("WARNING: not_independent_trust_domain"), own);
        assert!(out.contains("evidence_and_custody_are_declared_not_authenticated"));
    }
}

#[test]
fn backup_posture_check_never_passes_old_evidence_and_records_the_answer_once() {
    let d = directory();
    let input = put(d.path(), "in.json", backup_evidence(1_000, false).to_string().as_bytes());
    let snapshot = d.path().join("out.json");
    let record = ["--json", "--output-snapshot", snapshot.to_str().unwrap()];
    let (code, out, err) = backup_posture(&input, &record);
    assert_eq!((code, err.as_str()), (3, ""), "{out}");
    let bytes = fs::read(&snapshot).unwrap();
    assert_eq!(bytes, out.trim_end().as_bytes());
    assert!(spud_backup::posture::BackupPosture::parse(&bytes).is_ok());
    assert_eq!(fs::metadata(&snapshot).unwrap().permissions().mode() & 0o7777, 0o600);
    let (code, out, _) = backup_posture(&input, &record);
    assert!(code == 2 && out.contains("\"reason\":\"snapshot_exists\""), "{out}");
    assert_eq!(fs::read(&snapshot).unwrap(), bytes);
    // No limits, no answer: there is no default.
    let (code, out, _) = run(&["backup-posture-check", "--input", input.to_str().unwrap()]);
    assert!(code == 2 && out.contains("REFUSED: invalid_arguments"), "{out}");
    let link = d.path().join("link.json");
    std::os::unix::fs::symlink(&input, &link).unwrap();
    let (code, out, _) = backup_posture(&link, &[]);
    assert!(code == 2 && out.contains("REFUSED: symbolic_path_refused"), "{out}");
}

#[test]
fn the_checks_are_in_the_help_and_bounded_in_arguments() {
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    for verb in spudctl::operator_check::VERBS {
        assert!(out.contains(verb));
        let mut many = vec!["a"; spudctl::operator_check::max_args(verb) + 1];
        many[0] = verb;
        let (code, _, err) = run(&many);
        assert!(code == 2 && err.contains("invalid_arguments"));
        let (code, out, _) = run(&[verb, "--json"]);
        assert!(code == 2 && out.contains("\"reason\":\"invalid_arguments\""));
    }
}
