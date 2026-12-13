//! All three caller slots, exact rollback, stale inputs, and revision-specific admission.
use serde_json::Value;
use spud_ai::profiles::{Config, DEFAULTS, Qualifications, Registry, Role};
use spud_proto::digest::sha256_hex;
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn write(path: &Path, bytes: &[u8]) {
    spud_store::fs::write_private_file_atomic(path, bytes).unwrap();
}
fn call(args: &[&str], error: Option<&str>) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_spudd")).arg("model-swap").args(args).output().unwrap();
    if let Some(e) = error {
        assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains(e), "{out:?}");
        return Value::Null;
    }
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}
fn name(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn all_models() -> String {
    let mut config = Config::parse(DEFAULTS).unwrap();
    let mut b = config.profile("defense-security").unwrap().clone();
    b.id = "defense-line2".into();
    b.roles = vec![Role::ActionReview];
    config.fallback.insert(Role::ActionReview, vec![b.id.clone()]);
    config.profiles.push(b);
    format!("# retain this exact rollback comment\n{}", toml::to_string_pretty(&config).unwrap())
}

#[test]
fn prep_and_verify_all_three_on_the_real_cli() {
    let temp = dir();
    let models = temp.path().join("models.toml");
    let weights = temp.path().join("weights");
    let bundle = temp.path().join("bundle");
    let original = all_models();
    write(&models, original.as_bytes());
    write(&weights, b"sample weights");
    write(&bundle, b"sample serving catalog");
    let before = Config::parse(&original).unwrap();
    let show = call(&["inspect", "--models", name(&models)], None);
    assert_eq!(show["slots"].as_array().unwrap().len(), 3);
    // From the canonical pre-revision defaults. Old qualification receipts must still match.
    assert_eq!(
        before.profile("defense-d1").unwrap().hash().unwrap(),
        "d281f66f8d9e6fe0f225b16acb28688c9cbd16a08395f4550e114620368940ac"
    );
    assert_eq!(
        before.profile("defense-security").unwrap().hash().unwrap(),
        "e68e57e928ae9202f875097cb4bd93b2a3c1c0a394b019f7cfb8ff491887b100"
    );
    let mut other_slot_config: Option<Vec<u8>> = None;
    for (slot, alias) in [("chat-a", "defense-security"), ("chat-b", "defense-line2"), ("d1", "defense-d1")] {
        let output = temp.path().join(slot);
        let result = call(
            &[
                "prepare",
                "--slot",
                slot,
                "--models",
                name(&models),
                "--expect-config",
                show["config_sha256"].as_str().unwrap(),
                "--weights-sha256",
                sha256_hex(b"sample weights").as_str(),
                "--serving-bundle-sha256",
                sha256_hex(b"sample serving catalog").as_str(),
                "--output",
                name(&output),
            ],
            None,
        );
        let check = [
            "verify",
            "--packet",
            name(&output),
            "--expect-plan",
            result["plan_sha256"].as_str().unwrap(),
            "--weights",
            name(&weights),
            "--serving-bundle",
            name(&bundle),
        ];
        let artifact_check = call(&check, None);
        assert_eq!(artifact_check["status"], "local_files_verified");
        assert_eq!(artifact_check["incumbent_config_checked"], false);
        let mut with_incumbent = check.to_vec();
        with_incumbent.extend(["--current-models", name(&models)]);
        assert_eq!(call(&with_incumbent, None)["incumbent_config_checked"], true);
        if let Some(prior) = other_slot_config.as_deref() {
            write(&models, prior);
            call(&with_incumbent, Some("swap_current_config_changed"));
            assert_eq!(fs::read(&models).unwrap(), prior);
            write(&models, original.as_bytes());
        }
        other_slot_config = Some(fs::read(output.join("candidate-models.toml")).unwrap());
        assert_eq!(fs::read(output.join("rollback-models.toml")).unwrap(), original.as_bytes());
        assert_eq!(fs::read(&models).unwrap(), original.as_bytes());
        let changed = Config::load(&output.join("candidate-models.toml")).unwrap();
        assert_eq!(before.fallback, changed.fallback);
        for p in &before.profiles {
            let current = changed.profile(&p.id).unwrap();
            assert_eq!(p.mode, current.mode);
            assert_eq!(p.roles, current.roles);
            assert_eq!(p.hash().unwrap() == current.hash().unwrap(), p.id != alias);
        }
        write(&weights, b"foreign weights");
        call(&check, Some("swap_artifact_mismatch"));
        write(&weights, b"sample weights");
        write(&output.join("candidate-models.toml"), DEFAULTS.as_bytes());
        call(&check, Some("swap_packet_member_changed"));
    }
}

#[test]
fn stale_input_absent_slot_and_invalid_hashes_do_not_publish() {
    let temp = dir();
    let p = temp.path().join("models.toml");
    let output = temp.path().join("packet");
    write(&p, DEFAULTS.as_bytes());
    let show = call(&["inspect", "--models", name(&p)], None);
    assert!(show["slots"].as_array().unwrap().iter().any(|row| row["slot"] == "chat-b" && row["status"] == "absent"));
    let prepare = |slot: &str, current: &str, weights: &str, err: Option<&str>| {
        call(
            &[
                "prepare",
                "--models",
                name(&p),
                "--slot",
                slot,
                "--expect-config",
                current,
                "--weights-sha256",
                weights,
                "--serving-bundle-sha256",
                sha256_hex(b"bundle").as_str(),
                "--output",
                name(&output),
            ],
            err,
        )
    };
    let pin = show["config_sha256"].as_str().unwrap();
    let w = sha256_hex(b"weights");
    prepare("chat-a", w.as_str(), w.as_str(), Some("swap_current_config_changed"));
    prepare("chat-b", pin, w.as_str(), Some("swap_slot_absent"));
    prepare("chat-a", pin, &"0".repeat(64), Some("invalid_model_revision"));
    assert!(!output.exists());
    prepare("chat-a", pin, w.as_str(), None);
    prepare("chat-a", pin, w.as_str(), Some("swap_output_exists"));
    let c = Config::load(&output.join("candidate-models.toml")).unwrap();
    assert_eq!(Registry::new(c, &Qualifications::default(), "fixture").err().unwrap().code(), "model_not_qualified");
}

#[test]
fn changing_either_pin_invalidates_a_receipt_and_two_names_cannot_count_the_same_known_weights_twice() {
    let mut c = Config::parse(&all_models()).unwrap();
    let rev = spud_ai::profiles::ModelRevision {
        weights_sha256: sha256_hex(b"weights"),
        serving_bundle_sha256: sha256_hex(b"bundle"),
        weights_catalog: false,
        serving_catalog: false,
    };
    for p in &mut c.profiles {
        p.revision = Some(rev.clone());
    }
    assert_eq!(c.action_review_profile().unwrap_err().code(), "action_review_reuses_investigate_weights");
    let mut p = c.profile("defense-security").unwrap().clone();
    let tmp = dir();
    let path = tmp.path().join("receipts");
    write(&path, &serde_json::to_vec(&vec![(p.hash().unwrap(), "fixtures")]).unwrap());
    let mut receipts = Qualifications::load(&path).unwrap();
    assert!(!receipts.holds(&p, "fixtures").unwrap(), "historical receipt has no contract binding");
    let fixture = spud_ai::profiles::Fixture {
        messages: vec![spud_ai::budget::Message::user("Synthetic qualification")],
        scope: spud_ai::verdict::VerdictScope {
            seed_id: "E1".into(), observed: ["E1".into()].into(), ..Default::default()
        },
        expected: "needs_review".into(),
    };
    let reply = br#"{"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,"primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
    let set = spud_ai::profiles::evaluate_with(&p, &[fixture], |_| Ok(spud_proto::strict::parse(reply, &Default::default()).unwrap()), &mut receipts).unwrap();
    receipts.save(&path).unwrap();
    let licensed = Qualifications::load(&path).unwrap();
    assert!(licensed.holds(&p, &set).unwrap());
    p.revision.as_mut().unwrap().serving_bundle_sha256 = sha256_hex(b"new unit and tokenizer");
    assert!(!licensed.holds(&p, &set).unwrap());
    p.revision = Some(rev);
    p.revision.as_mut().unwrap().weights_sha256 = sha256_hex(b"different weights");
    assert!(!licensed.holds(&p, &set).unwrap());
}

#[test]
fn verifies_shards_and_serving_members_and_refuses_tampering_or_escaping_paths() {
    let temp = dir();
    let base = temp.path();
    let weights = base.join("weights.sha256");
    let bundle = base.join("serving.sha256");
    let models = base.join("models.toml");
    let shards = base.join("shards");
    fs::create_dir(&shards).unwrap();
    fs::set_permissions(&shards, fs::Permissions::from_mode(0o700)).unwrap();
    write(&models, DEFAULTS.as_bytes());
    write(&shards.join("part1"), b"one");
    write(&shards.join("part2"), b"two");
    write(&base.join("tokenizer"), b"data");
    let first = sha256_hex(b"one");
    let second = sha256_hex(b"two");
    let serving = format!("{} *tokenizer\n", sha256_hex(b"data"));
    write(&bundle, serving.as_bytes());
    let stage = |label: &str, catalog: &str| {
        write(&weights, catalog.as_bytes());
        let packet = base.join(label);
        let plan = call(
            &[
                "prepare",
                "--models",
                name(&models),
                "--slot",
                "d1",
                "--expect-config",
                sha256_hex(DEFAULTS.as_bytes()).as_str(),
                "--weights-sha256",
                sha256_hex(catalog.as_bytes()).as_str(),
                "--weights-catalog",
                "--serving-bundle-sha256",
                sha256_hex(serving.as_bytes()).as_str(),
                "--serving-catalog",
                "--output",
                name(&packet),
            ],
            None,
        );
        (packet, plan["plan_sha256"].as_str().unwrap().to_owned())
    };
    let verify = |packet: &Path, plan: &str, failure| {
        call(
            &[
                "verify",
                "--packet",
                name(packet),
                "--expect-plan",
                plan,
                "--weights",
                name(&weights),
                "--serving-bundle",
                name(&bundle),
            ],
            failure,
        )
    };
    let (packet, plan) = stage("good", &format!("{first}  ./shards/part1\n{second} *shards/part2\n"));
    let report = verify(&packet, &plan, None);
    assert_eq!(report["weights_members_verified"], 2);
    assert_eq!(report["serving_members_verified"], 1);
    write(&shards.join("part2"), b"changed");
    verify(&packet, &plan, Some("swap_artifact_mismatch"));
    write(&shards.join("part2"), b"two");
    fs::rename(&shards, base.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(base.join("elsewhere"), &shards).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_spudd"))
        .args([
            "model-swap",
            "verify",
            "--packet",
            name(&packet),
            "--expect-plan",
            &plan,
            "--weights",
            name(&weights),
            "--serving-bundle",
            name(&bundle),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success(), "an intermediate symlink must refuse even if the bytes match");
    for (label, catalog) in [
        ("traversal", format!("{first}  ../part1\n")),
        ("absolute", format!("{first}  /part1\n")),
        ("duplicate", format!("{first}  part1\n{first}  ./part1\n")),
    ] {
        let (packet, plan) = stage(label, &catalog);
        verify(&packet, &plan, Some("swap_invalid_catalog"));
    }
}
