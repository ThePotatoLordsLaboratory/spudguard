use super::*;
use crate::verdict_eval::cli;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn only_expected() -> Shares {
    Shares { expected_activity: 1.0, needs_review: 0.0, suspicious: 0.0, insufficient_evidence: 0.0 }
}

#[test]
fn a_small_run_builds_checked_cases() {
    let g = generate(&Options { count: 40, shares: only_expected(), ..Options::default() }).unwrap();
    assert_eq!(g.training.len(), 40);
    let text = jsonl_text(&g.training).unwrap();
    assert_eq!(text.lines().count(), 40);
}

#[test]
fn the_commands_write_new_files_and_the_export_matches() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let set = dir.path().join("set.json");
    let jsonl = dir.path().join("train.jsonl");
    let (s, j) = (set.to_str().unwrap(), jsonl.to_str().unwrap());
    // A run that cannot be balanced from the families there are is refused before any file.
    let line = cli::main(&args(&["generate-training", "--count", "30", "--seed", "4", "--out-set", s, "--out-jsonl", j]));
    if line.is_err() {
        assert!(!set.exists() && !jsonl.exists());
        return;
    }
    let line = line.unwrap();
    assert!(line.contains("cases=30") && line.contains("written:"), "{line}");
    // The set loads and checks; its export is the same JSON Lines.
    let checked = cli::main(&args(&["check", "--fixtures", s])).unwrap();
    assert!(checked.contains("cases=30"), "{checked}");
    let again = dir.path().join("again.jsonl");
    cli::main(&args(&["training-export", "--fixtures", s, "--out", again.to_str().unwrap()])).unwrap();
    assert_eq!(std::fs::read(&again).unwrap(), std::fs::read(&jsonl).unwrap());
    // Nothing is overwritten.
    let code = cli::main(&args(&["generate-training", "--count", "30", "--seed", "4", "--out-set", s, "--out-jsonl", j])).unwrap_err().code();
    assert_eq!(code, "training_output_exists");
    // The qualification set carries no targets: it cannot be exported.
    let qualify = format!("{}/tests/fixtures/verdict-ev2-qualify.json", env!("CARGO_MANIFEST_DIR"));
    let out = dir.path().join("q.jsonl");
    let code = cli::main(&args(&["training-export", "--fixtures", &qualify, "--out", out.to_str().unwrap()])).unwrap_err().code();
    assert_eq!(code, "training_case_without_target");
    assert!(!out.exists());
}

#[test]
fn the_command_line_is_parsed_strictly() {
    for bad in [
        vec!["generate-training", "--count", "10"],
        vec!["generate-training", "--count", "x", "--seed", "1", "--out-set", "a", "--out-jsonl", "b"],
        vec!["generate-training", "--count", "10", "--seed", "1", "--out-set", "a", "--out-jsonl", "b", "--fixtures", "c"],
        vec!["training-export", "--fixtures", "a"],
        vec!["training-export", "--fixtures", "a", "--out", "b", "--approved-window"],
    ] {
        assert_eq!(cli::parse_args(&args(&bad)).unwrap_err().code(), "usage", "{bad:?}");
    }
    let c = cli::parse_args(&args(&["generate-training", "--count", "10", "--seed", "1", "--out-set", "a.json", "--out-jsonl", "b", "--holdout-families", "2"])).unwrap();
    assert_eq!(
        c,
        cli::Command::GenerateTraining { count: 10, seed: 1, out_set: "a.json".into(), out_jsonl: "b".into(), holdout_families: 2 }
    );
    assert_eq!(cli::with_part(std::path::Path::new("/srv/x/set.json"), "holdout"), std::path::PathBuf::from("/srv/x/set.holdout.json"));
}

/// Every family builds, for every slot it can fill, on many draws.
#[test]
fn every_family_builds_its_slots() {
    let guard = gate_guard().unwrap();
    let all = families::all().unwrap();
    let mut state = SteerState::default();
    for f in &all {
        let mut proposes = vec![false];
        if f.may_propose {
            proposes.push(true);
        }
        if f.disposition == "suspicious" && !f.may_not_propose {
            proposes.retain(|p| *p);
        }
        for propose in proposes {
            for n in 0..12u64 {
                let slot = Slot { disposition: f.disposition, propose };
                let made = make(f, slot, &format!("check/{}/{n}", f.id), &[99, n], n % 2 == 0, &mut state, &guard);
                let made = made.unwrap_or_else(|e| panic!("{} propose={propose} draw {n}: {}", f.id, e.code()));
                assert_eq!(made.clean.target.disposition, f.disposition, "{}", f.id);
            }
        }
    }
}

/// The full tests, from outside.
mod full;
