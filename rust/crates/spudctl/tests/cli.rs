#![forbid(unsafe_code)]
use std::process::Command;
#[test]
fn compiled_cli_refuses_production_and_validates_explicit_local_input() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let file = root.path().join("fixture.json");
    spud_store::fs::write_private_file_atomic(&file, b"{\"fixture\":1}").unwrap();
    let binary = env!("CARGO_BIN_EXE_spudctl");
    let out = Command::new(binary).env_clear().arg("json-check").arg(&file).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("canonical_sha256"));
    let out = Command::new(binary).env_clear().args(["promote", "/explicit/fixture"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stdout).unwrap().contains("production_operation_not_qualified"));
    let out = Command::new(binary).env_clear().args(["json-check", "relative.json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stdout).unwrap().contains("absolute_path_required"));
}
#[test]
fn compiled_cli_takes_a_rollback_skip_with_its_reason() {
    // The longest release line reaches the release parser (the config is then missing).
    let out = Command::new(env!("CARGO_BIN_EXE_spudctl"))
        .env_clear()
        .args(["release", "rollback", "--config", "/absent/spudctl.toml", "--to", "x", "--skip", "rehearse,smoke", "--reason", "state already migrated"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    assert!(!text.contains("invalid_arguments"), "{text}");
    let out = Command::new(env!("CARGO_BIN_EXE_spudctl"))
        .env_clear()
        .args(["release", "rollback", "--config", "/absent/spudctl.toml", "--to", "x", "--skip", "rehearse"])
        .output()
        .unwrap();
    assert!(String::from_utf8(out.stdout).unwrap().contains("rollback_skip_reason_required"));
}
#[test]
fn compiled_cli_rejects_extra_arguments_instead_of_truncating() {
    for args in [
        vec!["--help", "x", "y", "z", "ignored"],
        vec!["json-check", "/tmp/fixture", "extra"],
        vec!["promote", "/production", "extra", "x", "y"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_spudctl")).env_clear().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8(out.stderr).unwrap().contains("invalid_arguments"));
    }
}

#[test]
fn compiled_remediation_routes_long_arguments_and_refuses_unsigned_apply() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let file = root.path().join("proposal.json");
    spud_store::fs::write_private_file_atomic(&file, b"{}").unwrap();
    let binary = env!("CARGO_BIN_EXE_spudctl");
    let out = Command::new(binary).env_clear().args(["remediate", "dry-run"]).arg(root.path()).arg(file).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stderr.is_empty()); // Reached the strict proposal parser, not the argv cap.
    let out = Command::new(binary).env_clear().args(["remediate", "apply"]).arg(root.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stdout).unwrap().contains("remediation_executor_context_required"));
    assert!(!root.path().join(".spud-remediation").exists());
}

#[test]
fn compiled_release_status_uses_config_without_creating_state() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let config = root.path().join("spudctl.toml");
    let body = format!("[paths]\nstate_dir = {:?}\nreleases_dir = {:?}\ncurrent_link = {:?}\n", root.path().join("state"), root.path().join("releases"), root.path().join("current"));
    spud_store::fs::write_private_file_atomic(&config, body.as_bytes()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_spudctl")).env_clear().args(["release", "status", "--config"]).arg(config).output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["execution"], "none");
    assert_eq!(v["status"], "ok");
    assert!(!root.path().join("state").exists());
}
