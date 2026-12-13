#![forbid(unsafe_code)]
use std::io::Write;
use std::process::{Command, Stdio};
#[test]
fn binaries_require_explicit_checks_and_never_report_execution_ready() {
    spud_response::denylist::enable_test_site();
    for bin in [env!("CARGO_BIN_EXE_sg-verify"), env!("CARGO_BIN_EXE_sg-apply"), env!("CARGO_BIN_EXE_sg-guardian")] {
        let out = Command::new(bin).env_clear().stdin(Stdio::null()).output().unwrap();
        assert!(!out.status.success());
        assert_eq!(out.stderr, b"explicit_check_input_required\n");
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sg-apply"))
        .env_clear()
        .arg("--check-record")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut raw = vec![1];
    raw.extend_from_slice(&9901u32.to_be_bytes());
    raw.push(2);
    raw.extend_from_slice(&120u16.to_be_bytes());
    raw.extend_from_slice(&[0; 32]);
    cmd.stdin.take().unwrap().write_all(&raw).unwrap();
    let out = cmd.wait_with_output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stderr, b"input_validated_execution_unqualified\n");
    assert!(out.stdout.is_empty());
    let out = Command::new(env!("CARGO_BIN_EXE_sg-verify"))
        .env_clear()
        .arg("--check-manifest")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.stderr, b"invalid_input\n");
}

#[test]
fn unsigned_cleanup_refuses_non_operator_input_before_loading_config() {
    spud_response::denylist::enable_test_site();
    for args in
        [vec!["--console-release", "00000000-0000-4000-8000-000000000001"], vec!["--console-breakglass-release-all"]]
    {
        let out =
            Command::new(env!("CARGO_BIN_EXE_sg-apply")).env_clear().args(args).stdin(Stdio::null()).output().unwrap();
        assert!(!out.status.success());
        assert_eq!(out.stderr, b"operator_session_required\n");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn debug_profile_requires_explicit_environment_guard() {
    spud_response::denylist::enable_test_site();
    for bin in [env!("CARGO_BIN_EXE_sg-verify"), env!("CARGO_BIN_EXE_sg-apply"), env!("CARGO_BIN_EXE_sg-guardian")] {
        let out = Command::new(bin).env_clear().args(["--netns-test", "/nonexistent", "init"]).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(out.stderr, b"test_profile_refused\n");
        assert!(out.stdout.is_empty());
    }
}
