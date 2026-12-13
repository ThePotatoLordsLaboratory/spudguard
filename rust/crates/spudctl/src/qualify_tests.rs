//! `release qualify` tests: FakeRunner and private temporary directories only.
//! No real `systemd-run`, no user switch, no network.
use super::*;
use crate::config::{ReleaseApproval, ReleaseApprovalMode};
use crate::receipts::{ReceiptStore, verify_dir};
use crate::release::{release_gates, stage};
use crate::sim::FakeRunner;
use std::os::unix::fs::PermissionsExt;

const REQ: [&str; 2] = ["store.lock_preserved", "notify/batches::renderable"];

fn g<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.get(k).unwrap()
}

fn private_root() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn config(root: &Path) -> Config {
    let mut cfg = Config::default();
    cfg.paths.state_dir = root.join("state");
    cfg.paths.releases_dir = root.join("releases");
    cfg.paths.current_link = root.join("current");
    std::fs::create_dir(&cfg.paths.releases_dir).unwrap();
    cfg.qualify.allowed_programs = vec!["/usr/bin/fixture-interpreter".into()];
    // Host-method approval skips detached signatures, so the gate tests isolate qualification.
    cfg.release_approval = Some(ReleaseApproval { mode: ReleaseApprovalMode::HostMethod, minimum_grade: None });
    cfg
}

fn manifest(required: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema": MANIFEST_SCHEMA,
        "required_tests": required,
        "suites": [
            {"id": "unit", "argv": ["bin/suite-a", "--report"], "timeout_secs": 60, "required": true},
            {"id": "extra", "argv": ["bin/suite-b"], "timeout_secs": 30, "required": false},
        ],
    }))
    .unwrap()
}

fn source(root: &Path, name: &str, manifest: Option<&[u8]>) -> PathBuf {
    let src = root.join(name);
    std::fs::create_dir_all(src.join("bin")).unwrap();
    std::fs::create_dir_all(src.join("qualification")).unwrap();
    for prog in ["suite-a", "suite-b"] {
        let p = src.join("bin").join(prog);
        std::fs::write(&p, b"fixture program").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(src.join("data.txt"), name).unwrap();
    if let Some(m) = manifest {
        std::fs::write(src.join("qualification/test-manifest.json"), m).unwrap();
    }
    src
}

fn staged(ctx: &mut Ctx<'_, FakeRunner>, root: &Path, name: &str, manifest: Option<&[u8]>) -> Sha256Hex {
    let src = source(root, name, manifest);
    let out = stage(ctx, &src).unwrap();
    assert!(out.ok(), "{:?}", out.draft);
    parse_release_id(out.draft.details["release_id"].as_str().unwrap()).unwrap()
}

fn results(lines: &[&str]) -> Vec<u8> {
    let mut s = format!("{RESULTS_HEADER}\n");
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s.into_bytes()
}

fn ok_output(stdout: Vec<u8>) -> CommandOutput {
    CommandOutput { status: Some(0), stdout, stderr: b"fixture-stderr-marker\n".to_vec(), elapsed_ms: 1200, ..Default::default() }
}

fn program_of(spec: &CommandSpec) -> String {
    let p = spec.args.iter().skip_while(|a| *a != "--").nth(1).unwrap();
    Path::new(p).file_name().unwrap().to_string_lossy().into_owned()
}

/// Suite A reports both required IDs as passed; suite B reports an optional ID.
fn passing(spec: &CommandSpec) -> CommandOutput {
    match program_of(spec).as_str() {
        "suite-a" => ok_output(results(&["pass store.lock_preserved", "pass notify/batches::renderable", "skip optional.slow"])),
        _ => ok_output(results(&["pass extra.check"])),
    }
}

fn inventory_of(src: &Path) -> Inventory {
    crate::inventory::inventory(src, &crate::inventory::InventoryLimits::default_for(false)).unwrap()
}

#[test]
fn manifest_accepted_and_each_malformed_kind_refused() {
    let root = private_root();
    let cfg = config(root.path());
    let inv = inventory_of(&source(root.path(), "src", None));
    let ok = parse_manifest(&manifest(&REQ), &cfg.qualify, &inv).unwrap();
    assert_eq!(ok.required.len(), 2);
    assert_eq!(ok.suites.len(), 2);
    assert_eq!(ok.suites[0].program, Program::Release("bin/suite-a".into()));
    let base: serde_json::Value = serde_json::from_slice(&manifest(&REQ)).unwrap();
    let edit = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = base.clone();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let suite = |f: &dyn Fn(&mut serde_json::Value)| edit(&|v| f(&mut v["suites"][0]));
    let too_many: Vec<serde_json::Value> = (0..=MAX_SUITES)
        .map(|i| serde_json::json!({"id": format!("s{i}"), "argv": ["bin/suite-a"], "timeout_secs": 1, "required": true}))
        .collect();
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("not json", b"not json".to_vec(), "qualify_manifest_invalid"),
        ("duplicate key", br#"{"schema":"a","schema":"b","required_tests":[],"suites":[]}"#.to_vec(), "qualify_manifest_invalid"),
        ("unknown key", edit(&|v| v["waivers"] = serde_json::json!([])), "qualify_manifest_invalid"),
        ("unknown suite key", suite(&|s| s["env"] = serde_json::json!({})), "qualify_manifest_invalid"),
        ("missing field", suite(&|s| { s.as_object_mut().unwrap().remove("required"); }), "qualify_manifest_invalid"),
        ("float timeout", suite(&|s| s["timeout_secs"] = serde_json::json!(1.5)), "qualify_manifest_invalid"),
        ("schema", edit(&|v| v["schema"] = "spudguard.qualify-manifest.v0".into()), "qualify_manifest_schema"),
        ("zero required", edit(&|v| v["required_tests"] = serde_json::json!([])), "qualify_no_required_ids"),
        ("duplicate required", edit(&|v| v["required_tests"] = serde_json::json!(["a.b", "a.b"])), "qualify_duplicate_required_id"),
        ("bad test id", edit(&|v| v["required_tests"] = serde_json::json!(["has space"])), "qualify_test_id_invalid"),
        ("long test id", edit(&|v| v["required_tests"] = serde_json::json!(["a".repeat(129)])), "qualify_test_id_invalid"),
        ("bad suite id", suite(&|s| s["id"] = "Unit".into()), "qualify_suite_id_invalid"),
        ("duplicate suite", edit(&|v| v["suites"][1]["id"] = "unit".into()), "qualify_duplicate_suite"),
        ("no suites", edit(&|v| v["suites"] = serde_json::json!([])), "qualify_manifest_bounds"),
        ("too many suites", edit(&|v| v["suites"] = serde_json::Value::Array(too_many.clone())), "qualify_manifest_bounds"),
        ("timeout zero", suite(&|s| s["timeout_secs"] = 0.into()), "qualify_manifest_bounds"),
        ("timeout too long", suite(&|s| s["timeout_secs"] = (MAX_SUITE_TIMEOUT_SECS + 1).into()), "qualify_manifest_bounds"),
        ("empty argv", suite(&|s| s["argv"] = serde_json::json!([])), "qualify_manifest_bounds"),
        ("specifier", suite(&|s| s["argv"] = serde_json::json!(["bin/suite-a", "%h"])), "qualify_argument_unsupported"),
        ("variable", suite(&|s| s["argv"] = serde_json::json!(["bin/suite-a", "$HOME"])), "qualify_argument_unsupported"),
        ("outside program", suite(&|s| s["argv"] = serde_json::json!(["/usr/bin/other"])), "qualify_program_not_allowed"),
        ("missing program", suite(&|s| s["argv"] = serde_json::json!(["bin/absent"])), "qualify_program_not_allowed"),
        ("not executable", suite(&|s| s["argv"] = serde_json::json!(["data.txt"])), "qualify_program_not_allowed"),
        ("escape", suite(&|s| s["argv"] = serde_json::json!(["../bin/suite-a"])), "qualify_program_not_allowed"),
    ];
    for (name, bytes, code) in cases {
        assert_eq!(parse_manifest(&bytes, &cfg.qualify, &inv).unwrap_err().code(), code, "{name}");
    }
    let allowed = suite(&|s| s["argv"] = serde_json::json!(["/usr/bin/fixture-interpreter", "-m", "tests"]));
    let m = parse_manifest(&allowed, &cfg.qualify, &inv).unwrap();
    assert_eq!(m.suites[0].program, Program::Allowed("/usr/bin/fixture-interpreter".into()));
}

#[test]
fn results_format_is_strict() {
    let mut budget = 100;
    let r = parse_results(&results(&["pass a.b", "fail c", "skip d", "pass a.b"]), &mut budget).unwrap();
    assert_eq!(r["a.b"], TestOutcome::Pass);
    assert_eq!(r["c"], TestOutcome::Fail);
    assert_eq!(budget, 96);
    let r = parse_results(&results(&["pass a", "fail a"]), &mut 100).unwrap();
    assert_eq!(r["a"], TestOutcome::Conflict);
    for bad in [
        b"".to_vec(),
        b"pass a\n".to_vec(),
        format!("{RESULTS_HEADER}\npass a").into_bytes(),
        format!("{RESULTS_HEADER}\r\npass a\r\n").into_bytes(),
        results(&[""]),
        results(&["PASS a"]),
        results(&["pass  a"]),
        results(&["pass a b"]),
        results(&["ok a"]),
        vec![0xff, b'\n'],
    ] {
        assert_eq!(parse_results(&bad, &mut 100).unwrap_err().code(), "results_unparseable");
    }
    let mut small = 1;
    assert_eq!(parse_results(&results(&["pass a", "pass b"]), &mut small).unwrap_err().code(), "results_over_budget");
}

#[test]
fn suite_spec_is_confined_and_bounded() {
    let root = private_root();
    let cfg = config(root.path());
    let dir = cfg.paths.releases_dir.join("r");
    let suite = Suite { id: "unit".into(), program: Program::Release("bin/suite-a".into()), args: vec!["--report".into()], timeout_secs: 60, required: true };
    let spec = suite_spec(&cfg, &dir, &suite).unwrap();
    assert_eq!(spec.program, PathBuf::from(SYSTEMD_RUN));
    assert_eq!(spec.timeout, Duration::from_secs(90));
    assert_eq!(spec.max_output, cfg.qualify.max_output_bytes);
    let d = dir.to_string_lossy();
    let state = cfg.paths.state_dir.to_string_lossy();
    for want in [
        "--wait".to_string(), "--pipe".into(), "--property=User=spud-qualify".into(),
        format!("--property=WorkingDirectory={d}"), format!("--property=ReadOnlyPaths={d}"),
        format!("--property=InaccessiblePaths=-{state}"), "--property=InaccessiblePaths=-/etc/spudguard".into(),
        "--property=ProtectSystem=strict".into(), "--property=ProtectHome=yes".into(), "--property=PrivateTmp=yes".into(),
        "--property=TemporaryFileSystem=/tmp:rw,size=192M,mode=1777,nosuid,nodev".into(),
        "--property=PrivateNetwork=yes".into(), "--property=IPAddressDeny=any".into(), "--property=NoNewPrivileges=yes".into(),
        "--property=CapabilityBoundingSet=".into(), "--property=MemoryMax=512M".into(), "--property=CPUQuota=50%".into(),
        "--property=TasksMax=64".into(), "--property=RuntimeMaxSec=60".into(),
    ] {
        assert!(spec.args.contains(&want), "{want}");
    }
    let tail: Vec<&str> = spec.args.iter().skip_while(|a| *a != "--").skip(1).map(String::as_str).collect();
    assert_eq!(tail, [format!("{d}/bin/suite-a").as_str(), "--report"]);
    assert!(!spec.args.iter().any(|a| a.to_ascii_lowercase().contains("kill")));
    assert_eq!(suite_spec(&cfg, Path::new("/opt/with space/r"), &suite).unwrap_err().code(), "qualify_path_unsupported");
}

#[test]
fn pass_satisfies_promote_gate_only_for_that_tree() {
    let root = private_root();
    let cfg = config(root.path());
    let mut runner = FakeRunner::new();
    runner.on_command(passing);
    let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
    let a = staged(&mut ctx, root.path(), "a", Some(&manifest(&REQ)));
    let b = staged(&mut ctx, root.path(), "b", Some(&manifest(&REQ)));
    let mut d = ctx.draft("promote", &[]);
    assert_eq!(release_gates(&mut ctx, &mut d, &a).unwrap_err().code(), "release_not_qualified");
    let out = qualify(&mut ctx, a.as_str()).unwrap();
    assert!(out.ok(), "{:?}", out.draft);
    assert!(!out.dry_run && out.entry.is_some());
    assert_eq!(ctx.runner.commands.len(), 2);
    let det = &out.draft.details;
    assert_eq!(det["release_id"], Value::from(a.as_str()));
    assert_eq!(det["dry_run"], Value::from(false));
    assert_eq!(det["required_passed"].as_u64(), Some(2));
    assert!(det["test_manifest_sha256"].as_str().is_some());
    let suites = det["suites"].as_array().unwrap();
    assert_eq!(g(g(&suites[0], "results"), "store.lock_preserved"), &Value::from("pass"));
    assert_eq!(g(&suites[0], "exit").as_u64(), Some(0));
    assert_eq!(g(&suites[0], "duration_ms").as_u64(), Some(1200));
    // Captured output is never in the receipt, only its digest and size.
    let encoded = spud_proto::canonical(&Value::Object(det.clone())).unwrap();
    assert!(!encoded.contains("fixture-stderr-marker"));
    assert!(out.entry.as_ref().unwrap().receipt.stderr_tail.is_empty());
    let out_dir = cfg.paths.state_dir.join(OUTPUT_DIR);
    assert_eq!(std::fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777, 0o700);
    for s in suites {
        for stream in ["stdout", "stderr"] {
            let sha = g(g(s, stream), "sha256").as_str().unwrap();
            let path = out_dir.join(sha);
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            let bytes = std::fs::read(&path).unwrap();
            assert_eq!(spud_proto::digest::sha256_hex(&bytes).as_str(), sha);
            assert_eq!(g(g(s, stream), "bytes").as_u64(), Some(bytes.len() as u64));
        }
    }
    let mut d = ctx.draft("promote", &[]);
    release_gates(&mut ctx, &mut d, &a).unwrap();
    assert_eq!(d.details["qualify_receipt_sha256"], Value::from(out.entry.as_ref().unwrap().digest.as_str()));
    let mut d = ctx.draft("promote", &[]);
    assert_eq!(release_gates(&mut ctx, &mut d, &b).unwrap_err().code(), "release_not_qualified");
    std::fs::write(ctx.release_dir(&a).join("data.txt"), b"changed after qualification").unwrap();
    let mut d = ctx.draft("promote", &[]);
    assert_eq!(release_gates(&mut ctx, &mut d, &a).unwrap_err().code(), "release_drift");
    assert_eq!(verify_dir(&cfg.paths.state_dir.join("receipts")).unwrap().len(), ctx.chain.len());
}

#[test]
fn each_failing_case_fails_and_never_satisfies_promote() {
    let scenarios: [(&str, &str, Option<&str>); 11] = [
        ("fail", "qualify_required_failed", None),
        ("skip", "qualify_required_skipped", None),
        ("missing", "qualify_required_missing", None),
        ("conflict_across", "qualify_result_conflict", None),
        ("conflict_within", "qualify_result_conflict", None),
        ("unconfirmed", "qualify_required_unconfirmed", None),
        ("nonzero", "qualify_suite_failed", Some("exit_nonzero")),
        ("unparseable", "qualify_suite_failed", Some("results_unparseable")),
        ("timeout", "qualify_suite_failed", Some("timeout")),
        ("over_cap", "qualify_suite_failed", Some("output_over_cap")),
        ("signal", "qualify_suite_failed", Some("signal")),
    ];
    for (scenario, reason, suite_code) in scenarios {
        let root = private_root();
        let cfg = config(root.path());
        let mut runner = FakeRunner::new();
        runner.on_command(move |spec| {
            let a = program_of(spec) == "suite-a";
            let both = ["pass store.lock_preserved", "pass notify/batches::renderable"];
            let lines: Vec<&str> = match (scenario, a) {
                ("fail", true) => vec!["pass store.lock_preserved", "fail notify/batches::renderable"],
                ("skip", true) => vec!["pass store.lock_preserved", "skip notify/batches::renderable"],
                ("missing", true) => vec!["pass store.lock_preserved"],
                ("conflict_across", false) => vec!["fail store.lock_preserved"],
                ("conflict_within", true) => vec!["pass store.lock_preserved", "pass notify/batches::renderable", "skip store.lock_preserved"],
                ("unconfirmed", true) => vec!["pass store.lock_preserved"],
                ("unconfirmed", false) => vec!["pass notify/batches::renderable"],
                (_, true) => both.to_vec(),
                (_, false) => vec![],
            };
            let mut out = ok_output(results(&lines));
            match (scenario, a) {
                ("unconfirmed", false) | ("nonzero", true) => out.status = Some(1),
                ("unparseable", true) => out.stdout = b"ok: 2 tests passed\n".to_vec(),
                ("timeout", true) => { out.status = None; out.timed_out = true; out.elapsed_ms = 90_000; }
                ("over_cap", true) => out.truncated = true,
                ("signal", true) => out.status = None,
                _ => {}
            }
            out
        });
        let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
        let id = staged(&mut ctx, root.path(), "a", Some(&manifest(&REQ)));
        let out = qualify(&mut ctx, id.as_str()).unwrap();
        assert_eq!(out.draft.result, ReceiptResult::Failed, "{scenario}");
        assert_eq!(out.draft.reason, Some(reason), "{scenario}");
        assert!(out.entry.is_some(), "{scenario}: failure is recorded");
        let suites = out.draft.details["suites"].as_array().unwrap();
        if let Some(code) = suite_code {
            assert_eq!(g(&suites[0], "code"), &Value::from(code), "{scenario}");
        }
        if scenario == "timeout" {
            assert_eq!(g(&suites[0], "not_finished"), &Value::from("timeout"));
            assert_eq!(g(&suites[0], "exit"), &Value::Null);
        }
        let mut d = ctx.draft("promote", &[]);
        assert_eq!(release_gates(&mut ctx, &mut d, &id).unwrap_err().code(), "release_not_qualified", "{scenario}");
        assert_eq!(verify_dir(&cfg.paths.state_dir.join("receipts")).unwrap().len(), ctx.chain.len());
    }
}

#[test]
fn later_failure_replaces_earlier_pass() {
    let root = private_root();
    let cfg = config(root.path());
    let mut runner = FakeRunner::new();
    runner.on_command(passing);
    let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
    let id = staged(&mut ctx, root.path(), "a", Some(&manifest(&REQ)));
    assert!(qualify(&mut ctx, id.as_str()).unwrap().ok());
    ctx.runner.on_command(|_| CommandOutput { status: Some(1), ..Default::default() });
    assert!(!qualify(&mut ctx, id.as_str()).unwrap().ok());
    let mut d = ctx.draft("promote", &[]);
    assert_eq!(release_gates(&mut ctx, &mut d, &id).unwrap_err().code(), "release_not_qualified");
}

#[test]
fn suite_that_changes_the_staged_tree_is_detected() {
    let root = private_root();
    let cfg = config(root.path());
    let mut runner = FakeRunner::new();
    let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
    let id = staged(&mut ctx, root.path(), "a", Some(&manifest(&REQ)));
    let target = ctx.release_dir(&id).join("data.txt");
    ctx.runner.on_command(move |spec| {
        std::fs::write(&target, b"written by a suite").unwrap();
        passing(spec)
    });
    let out = qualify(&mut ctx, id.as_str()).unwrap();
    assert_eq!(out.draft.result, ReceiptResult::Failed);
    assert_eq!(out.draft.reason, Some("qualify_tree_changed"));
    assert_eq!(out.draft.details["tree_changed_after"], Value::from("unit"));
    assert_eq!(ctx.runner.commands.len(), 1, "no suite runs after the tree changed");
}

#[test]
fn missing_or_unqualifiable_release_is_refused_before_running() {
    for case in ["no_manifest", "zero_required", "not_staged", "bad_id", "outside_program"] {
        let root = private_root();
        let cfg = config(root.path());
        let mut runner = FakeRunner::new();
        let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
        let (release, code) = match case {
            "no_manifest" => (staged(&mut ctx, root.path(), "a", None).as_str().to_owned(), "qualify_manifest_missing"),
            "zero_required" => (staged(&mut ctx, root.path(), "a", Some(&manifest(&[]))).as_str().to_owned(), "qualify_no_required_ids"),
            "outside_program" => {
                let mut m: serde_json::Value = serde_json::from_slice(&manifest(&REQ)).unwrap();
                m["suites"][0]["argv"] = serde_json::json!(["/usr/bin/not-allowed"]);
                (staged(&mut ctx, root.path(), "a", Some(&serde_json::to_vec(&m).unwrap())).as_str().to_owned(), "qualify_program_not_allowed")
            }
            "not_staged" => ("0".repeat(64), "release_not_staged"),
            _ => ("not-an-id".to_owned(), "invalid_release_id"),
        };
        let out = qualify(&mut ctx, &release).unwrap();
        assert_eq!(out.draft.result, ReceiptResult::Refused, "{case}");
        if case != "bad_id" {
            assert_eq!(out.draft.reason, Some(code), "{case}");
        }
        assert!(out.entry.is_some());
        assert!(ctx.runner.commands.is_empty(), "{case}");
    }
}

#[test]
fn dry_run_executes_nothing_and_its_receipt_is_refused_by_promote() {
    let root = private_root();
    let cfg = config(root.path());
    let mut runner = FakeRunner::new();
    let id = {
        let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
        staged(&mut ctx, root.path(), "a", Some(&manifest(&REQ)))
    };
    let receipts = cfg.paths.state_dir.join("receipts");
    let before = verify_dir(&receipts).unwrap().len();
    let mut dry = crate::runner::DryRunRunner::new(runner);
    let out = {
        let mut ctx = Ctx::new(&cfg, "fixture", &mut dry).unwrap();
        qualify(&mut ctx, id.as_str()).unwrap()
    };
    assert!(out.ok() && out.dry_run && out.entry.is_none());
    assert_eq!(out.draft.details["dry_run"], Value::from(true));
    assert!(!out.draft.details.contains_key("suites"), "nothing was executed");
    let plan = out.draft.details["plan"].as_array().unwrap();
    assert_eq!(plan.len(), 2);
    assert_eq!(g(&plan[0], "argv").as_array().unwrap()[0], Value::from(SYSTEMD_RUN));
    assert!(!cfg.paths.state_dir.join(OUTPUT_DIR).exists());
    assert_eq!(verify_dir(&receipts).unwrap().len(), before);
    // Even if a dry-run receipt were in the chain, promotion refuses it.
    ReceiptStore::open_existing(&receipts).unwrap().append(&out.draft, 1_793_000_100.0).unwrap();
    let mut runner = FakeRunner::new();
    let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
    let mut d = ctx.draft("promote", &[]);
    assert_eq!(release_gates(&mut ctx, &mut d, &id).unwrap_err().code(), "release_not_qualified");
    assert_eq!(verify_dir(&receipts).unwrap().len(), ctx.chain.len());
}

#[test]
fn release_document_manifest_example_parses() {
    let doc = include_str!("../RELEASES.md");
    let sample = doc.split("```json\n").nth(1).unwrap().split("```").next().unwrap();
    let q = QualifyCfg { allowed_programs: vec!["/usr/bin/python3".into()], ..Default::default() };
    let mut inv = Inventory::default();
    let entry = crate::inventory::FileEntry { sha256: Sha256Hex::zero(), size: 1, exec: true };
    inv.files.insert("bin/qualify-unit".into(), entry);
    let m = parse_manifest(sample.as_bytes(), &q, &inv).unwrap();
    assert_eq!((m.required.len(), m.suites.len()), (2, 2));
    assert_eq!(parse_manifest(sample.as_bytes(), &QualifyCfg::default(), &inv).unwrap_err().code(), "qualify_program_not_allowed");
}
