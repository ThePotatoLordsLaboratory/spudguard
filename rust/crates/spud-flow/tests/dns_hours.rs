//! The `spud-dns-hours` executable: status line, exit codes, private files, byte-identical rerun.
#![forbid(unsafe_code)]

use spud_flow::device_profile::dns;
use spud_flow::device_profile::dns_ingest::testing::{Log, Rng};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// A Tuesday, 00:00 UTC.
const T0: u64 = 20_837 * 86_400;

fn run(dir: &Path, input: &[u8], extra: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_spud-dns-hours"))
        .arg("--input")
        .arg("-")
        .arg("--state")
        .arg(dir.join("state.bin"))
        .arg("--output")
        .arg(dir.join("rows.jsonl"))
        .args(extra)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn the_binary_writes_rows_once_and_says_what_it_did() {
    let tmp = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let d = tmp.path();
    let mut rng = Rng(9);
    let mut log = Log::default();
    for h in 0..3 {
        log.normal_hour(&mut rng, "192.0.2.10", T0 + h * 3_600, 25);
        log.tunnel_hour(&mut rng, "192.0.2.22", T0 + h * 3_600, 30);
    }
    let until = (T0 + 3 * 3_600 + 300).to_string();
    let first = run(d, &log.bytes(), &["--until-unix", &until]);
    assert_eq!(first.status.code(), Some(0), "{}", String::from_utf8_lossy(&first.stderr));
    let status: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!((status["schema"].as_str(), status["status"].as_str()), (Some("spudguard.dns-hours-run/v1"), Some("ok")));
    assert_eq!((status["producer"]["rows_made"].as_u64(), status["output"]["rows_total"].as_u64()), (Some(6), Some(6)));
    let rows = std::fs::read(d.join("rows.jsonl")).unwrap();
    let parsed: Vec<_> = rows.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| dns::parse_dns_hour(l).unwrap()).collect();
    assert_eq!(parsed.len(), 6);
    assert!(parsed.iter().filter(|r| r.device.to_string() == "192.0.2.22").all(|r| r.high_entropy_labels == 30));
    for p in ["rows.jsonl", "state.bin"] {
        assert_eq!(std::fs::metadata(d.join(p)).unwrap().permissions().mode() & 0o777, 0o600, "{p}");
    }
    // The status line names no query and no label.
    assert!(!String::from_utf8_lossy(&first.stdout).contains("example"));
    let state = std::fs::read(d.join("state.bin")).unwrap();
    let again = run(d, &log.bytes(), &["--until-unix", &until]);
    assert_eq!(again.status.code(), Some(0));
    let status: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!((status["output_written"].as_bool(), status["state_written"].as_bool()), (Some(false), Some(false)));
    assert_eq!((std::fs::read(d.join("rows.jsonl")).unwrap(), std::fs::read(d.join("state.bin")).unwrap()), (rows, state));
}

#[test]
fn refusals_are_fixed_codes_and_partial_runs_exit_three() {
    let tmp = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let d = tmp.path();
    let bad = run(d, b"", &["--until-unix", "12"]);
    assert_eq!((bad.status.code(), String::from_utf8_lossy(&bad.stderr).trim()), (Some(1), "dns_hours_argument_invalid"));
    let mut log = Log::default();
    log.normal_hour(&mut Rng(1), "192.0.2.10", T0, 10);
    let input = [log.bytes(), b"{\"qname\":\"secret.example.com\"}\n".to_vec()].concat();
    let until = (T0 + 3_600 + 300).to_string();
    let partial = run(d, &input, &["--until-unix", &until]);
    assert_eq!(partial.status.code(), Some(3));
    let out = String::from_utf8_lossy(&partial.stdout);
    assert!(out.contains("\"status\":\"partial\"") && out.contains("dns_in_missing_key") && !out.contains("secret"), "{out}");
    assert!(d.join("rows.jsonl").exists());
}
