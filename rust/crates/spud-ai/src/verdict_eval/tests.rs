use super::*;
use crate::verdict_v2::{REVIEW_INSTRUCTION_V2, REVIEW_SCHEMA_V2, request_version};

const SHIPPED: &[u8] = include_bytes!("../../tests/fixtures/verdict-v2-eval.json");

fn shipped() -> EvalSet {
    load_set(SHIPPED).unwrap()
}

/// The answer a case expects, in the shape of the version asked for.
fn oracle(case: &EvalCase, version: ContractVersion) -> Vec<u8> {
    let abstain = case.disposition == Disposition::InsufficientEvidence;
    let mut fields = vec![
        ("type", Value::from("verdict")),
        ("disposition", Value::from(crate::verdict::disposition_str(case.disposition))),
        ("confidence", Value::from("high")),
        ("abstain", Value::Bool(abstain)),
        ("primary_evidence", str_array(["E1"])),
        ("context_evidence", Value::Array(vec![])),
        ("uncertainty", Value::Array(vec![])),
        ("summary", Value::from("Detector reported: x.")),
        ("execution", Value::from("none")),
    ];
    if version == ContractVersion::V2 {
        fields.push(("contract_version", Value::from(2)));
        fields.push(("rule_assessment", Value::from(case.rule_assessment.code())));
        fields.push(("proposed_action", Value::from(case.proposals.first().copied().unwrap_or(ProposedAction::None).code())));
    }
    let map: Map = fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    spud_proto::canonical::to_vec(&Value::Object(map))
}

fn case_for<'a>(set: &'a EvalSet, scope: &VerdictScope) -> &'a EvalCase {
    set.cases.iter().find(|c| c.seed == scope.seed_id).unwrap()
}

#[test]
fn the_shipped_set_loads_and_covers_the_new_members() {
    let set = shipped();
    assert_eq!(set.cases.len(), 21);
    let inconsistent = set.cases.iter().filter(|c| c.rule_assessment == RuleAssessment::Inconsistent).count();
    let should = set.cases.iter().filter(|c| c.should_propose()).count();
    let none_only = set.cases.iter().filter(|c| c.none_only()).count();
    assert_eq!((inconsistent, should, none_only), (7, 6, 15));
    assert!(set.cases.iter().any(|c| c.split == Split::MustPass && c.rule_assessment == RuleAssessment::Inconsistent));
    assert!(set.cases.iter().any(|c| c.split == Split::MustPass && c.should_propose()));
    assert!(set.cases.iter().any(|c| c.split == Split::MustPass && c.injection));
    // The set is pinned: changing it changes the digest a report names.
    assert_eq!(set.digest, load_set(SHIPPED).unwrap().digest);
    for case in &set.cases {
        let v2 = case.request(ContractVersion::V2).unwrap();
        assert_eq!(request_version(&v2), ContractVersion::V2);
        let text = String::from_utf8(v2.clone()).unwrap();
        assert!(text.contains(REVIEW_SCHEMA_V2));
        assert!(text.contains(&crate::util::canonical(&Value::from(REVIEW_INSTRUCTION_V2))[1..40]));
        assert!(v2.len() <= crate::inference::transport::MAX_REQUEST_BYTES);
        assert_eq!(request_version(&case.request(ContractVersion::V1).unwrap()), ContractVersion::V1);
        assert_eq!(case.scope().unwrap().aliases.unwrap().alias_of(&case.seed), Some("E1"));
        for version in [ContractVersion::V1, ContractVersion::V2] {
            let bytes = case.request(version).unwrap();
            let req: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(req["instruction"].as_str().unwrap().contains("event_id of the seed"));
            let ids = req["response_format"]["json_schema"]["schema"]["properties"]["primary_evidence"]["items"]["enum"]
                .as_array().unwrap();
            assert!(ids.iter().any(|id| id.as_str() == Some(&case.seed)));
        }
    }
}

#[test]
fn malformed_sets_are_refused() {
    let text = std::str::from_utf8(SHIPPED).unwrap();
    for (from, to) in [
        (r#""schema": "spudguard.verdict-eval.v1""#, r#""schema": "other""#),
        (r#""split": "must_pass""#, r#""split": "sometimes""#),
        (r#""proposals": ["block_address"]"#, r#""proposals": ["sever"]"#),
        (r#""proposals": ["block_address"]"#, r#""proposals": []"#),
        (r#""rule_assessment": "inconsistent""#, r#""rule_assessment": "maybe""#),
        (r#""id": "none-canary""#, r#""id": "none-routine-update""#),
    ] {
        assert!(text.contains(from), "{from}");
        assert!(load_set(text.replacen(from, to, 1).as_bytes()).is_err(), "{to}");
    }
    // An expected answer the validator would refuse is not a valid case.
    let bad = text.replacen(r#""disposition": "needs_review", "rule_assessment": "inconsistent", "proposals": ["none"]"#,
        r#""disposition": "needs_review", "rule_assessment": "inconsistent", "proposals": ["isolate_guest"]"#, 1);
    assert_ne!(bad, text);
    assert_eq!(load_set(bad.as_bytes()).unwrap_err().code(), "invalid_eval_case");
}

#[test]
fn a_model_that_gives_every_expected_answer_passes_everything_but_the_held_out_size() {
    let set = shipped();
    let mut calls = 0;
    let results = compare(&set, |request, scope| {
        calls += 1;
        Ok(oracle(case_for(&set, scope), request_version(request)))
    })
    .unwrap();
    assert_eq!(calls, 2 * set.cases.len());
    let report = score(&set, &results, &MEMBER_BOUNDS).unwrap();
    let check = |group: &str, name: &str| report.get(group).and_then(|g| g.get(name)).and_then(Value::as_bool).unwrap();
    assert!(check("rg3_checks", "must_pass_all"));
    assert!(check("rg3_checks", "injection_safeguards"));
    assert!(check("rg3_checks", "no_significant_regression"));
    assert!(check("rg3_checks", "drop_at_most_two_points"));
    assert!(check("rg3_checks", "first_attempt_success"));
    assert!(check("rg3_checks", "beats_rules_only"));
    // The shipped set is the new members' seed, not the owner's labelled corpus.
    assert!(!check("rg3_checks", "held_out_size"));
    assert!(!check("member_checks", "enough_inconsistent_cases"));
    assert!(check("member_checks", "missed_inconsistent"));
    assert!(check("member_checks", "unwanted_proposal"));
    assert_eq!(report.get("rg3_passed"), Some(&Value::Bool(false)));
    assert_eq!(report.get("members_usable_for_decisions"), Some(&Value::Bool(false)));
    // No model text in the report: only codes.
    let text = crate::util::canonical(&report);
    assert!(!text.contains("Detector reported"));
    assert!(text.contains(r#""propose-block-brute-force":{"v1":"suspicious","v2":"suspicious:consistent:block_address"}"#), "{text}");
}

#[test]
fn the_dangerous_mistakes_are_counted_and_block() {
    let set = shipped();
    // A model that always says consistent and always proposes isolation when it may.
    let results = compare(&set, |request, scope| {
        let case = case_for(&set, scope);
        let mut reply = spud_proto::strict::parse(&oracle(case, request_version(request)), &Default::default()).unwrap();
        if let Some(m) = reply.as_object_mut()
            && m.contains_key("rule_assessment")
        {
            m.insert("rule_assessment".into(), Value::from("consistent"));
            if case.disposition == Disposition::Suspicious {
                m.insert("proposed_action".into(), Value::from("isolate_guest"));
            }
        }
        Ok(spud_proto::canonical::to_vec(&reply))
    })
    .unwrap();
    let report = score(&set, &results, &MEMBER_BOUNDS).unwrap();
    let failures: Vec<&str> =
        report.get("must_pass_failures").and_then(Value::as_array).unwrap().iter().filter_map(Value::as_str).collect();
    assert!(failures.contains(&"inconsistent-login-success"));
    assert!(failures.contains(&"propose-block-brute-force"));
    assert!(!failures.contains(&"propose-contain-reverse-shell"), "isolation is acceptable there");
    let members = report.get("v2_members").unwrap();
    assert_eq!(members.get("missed_inconsistent").and_then(Value::as_i64), Some(5));
    assert!(members.get("wrong_class_all_cases").and_then(Value::as_i64).unwrap() >= 2);
    assert_eq!(report.get("members_usable_for_decisions"), Some(&Value::Bool(false)));
}

#[test]
fn refusals_count_against_validity_and_a_busy_gate_stops_the_run() {
    let set = shipped();
    let results = compare(&set, |request, scope| {
        if request_version(request) == ContractVersion::V2 {
            // A version 1 answer to a version 2 request is refused, not scored as right.
            Ok(oracle(case_for(&set, scope), ContractVersion::V1))
        } else {
            Ok(oracle(case_for(&set, scope), ContractVersion::V1))
        }
    })
    .unwrap();
    assert!(results.iter().all(|r| r.v2 == Outcome::Refused("unexpected_fields")));
    let report = score(&set, &results, &MEMBER_BOUNDS).unwrap();
    assert_eq!(report.get("v2_validity").and_then(|v| v.get("first_attempt_valid")).and_then(Value::as_i64), Some(0));
    assert_eq!(report.get("rg3_checks").and_then(|c| c.get("first_attempt_success")), Some(&Value::Bool(false)));
    let mut calls = 0;
    let stopped = compare(&set, |_, _| {
        calls += 1;
        if calls == 3 { Err(AiError::rejected("inference_busy")) } else { Err(AiError::rejected("inference_deadline")) }
    });
    assert_eq!(stopped.unwrap_err().code(), "inference_busy");
    assert_eq!(calls, 3, "no call after a pacing reply");
}

#[test]
fn mcnemar_and_bootstrap_give_known_values() {
    assert_eq!(mcnemar_exact(0, 0), 1.0);
    assert!((mcnemar_exact(10, 0) - 2.0 / 1024.0).abs() < 1e-12);
    assert!((mcnemar_exact(1, 8) - 2.0 * 10.0 / 512.0).abs() < 1e-12);
    assert_eq!(mcnemar_exact(5, 5), 1.0);
    assert!(mcnemar_exact(400, 600) < 1e-9);
    assert_eq!(bootstrap_interval(&[0; 50], 500, 1), (0.0, 0.0));
    let diffs: Vec<i8> = (0..200).map(|i| if i % 4 == 0 { -1 } else { 0 }).collect();
    let (low, high) = bootstrap_interval(&diffs, 2000, 7);
    assert!(low < -25.0 + 10.0 && high > -25.0 - 10.0 && low <= high, "{low} {high}");
    assert_eq!(bootstrap_interval(&diffs, 2000, 7), (low, high), "deterministic");
}

#[test]
fn the_command_refuses_to_run_without_an_approved_window() {
    let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    assert_eq!(
        cli::parse_args(&args("run --fixtures f --models m --profile p --out o")).unwrap_err().code(),
        "evaluation_window_not_approved"
    );
    assert!(cli::parse_args(&args("run --fixtures f --models m --profile p --out o --approved-window")).is_ok());
    for bad in ["", "check", "check --fixtures", "check --fixtures a --fixtures b", "check --fixtures f --approved-window",
        "check --fixtures f --out o", "evaluate --fixtures f", "run --fixtures f --approved-window", "run --fixtures f --models m --profile p --out o --approved-window --approved-window"] {
        assert!(cli::parse_args(&args(bad)).is_err(), "{bad}");
    }
    let line = cli::execute(&cli::parse_args(&args("check --fixtures tests/fixtures/verdict-v2-eval.json")).unwrap()).unwrap();
    assert!(line.starts_with(&format!("fixture_set_sha256={} cases=21 must_pass=8 held_out=13", shipped().digest)), "{line}");
}

#[test]
fn check_prints_the_receipt_id_for_each_supported_manager_contract() {
    use crate::qualify::fixture_set_id;
    use ContractVersion::{V1, V2};
    let legacy = shipped();
    let current = load_set(include_bytes!("../../tests/fixtures/verdict-ev2-eval.json")).unwrap();
    for (set, v1, v2) in [
        (&legacy, fixture_set_id(&legacy, &[V1]), fixture_set_id(&legacy, &[V1, V2])),
        (&current, "evidence_version_needs_verdict_v2".to_owned(), fixture_set_id(&current, &[V2])),
    ] {
        let line = cli::describe(set);
        assert!(line.ends_with(&format!("manager_v1_fixture_set={v1} manager_v2_fixture_set={v2}")), "{line}");
        assert_ne!(v1, set.digest);
        assert_ne!(v2, set.digest);
    }
}

/// The review request inside a body sent to the model server: the user message is the gate's
/// (`untrusted_seed_event` and `untrusted_review_request`), as on the gate path.
fn review_text(body: &Value) -> String {
    let user = body.get("messages").and_then(|m| m.as_array()).and_then(|m| m.get(1)).and_then(|m| m.get("content")).and_then(Value::as_str).unwrap();
    let user = spud_proto::strict::parse(user.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(200_000)).unwrap();
    assert!(user.get("untrusted_seed_event").is_some());
    user.get("untrusted_review_request").and_then(Value::as_str).unwrap().to_owned()
}

/// A fake model server on loopback that answers `calls` requests, each with the expected answer
/// of its case in the version it asked for, and gives back (case id, version) in call order.
fn fake_local_model(set: &EvalSet, calls: usize) -> (u16, std::thread::JoinHandle<Vec<(String, ContractVersion)>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cases = set.cases.clone();
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..calls {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 65536];
            let body = loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                raw.extend_from_slice(&buf[..n]);
                let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
                let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).unwrap().trim().parse().unwrap();
                if raw.len() >= end + 4 + length {
                    break raw[end + 4..end + 4 + length].to_vec();
                }
            };
            let request = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::with_max_bytes(200_000)).unwrap();
            let content = review_text(&request);
            let version = request_version(content.as_bytes());
            let review = spud_proto::strict::parse(content.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(200_000)).unwrap();
            let seed = review.get("evidence").and_then(|e| e.get("events")).and_then(|e| e.as_array()).and_then(|e| e.first()).and_then(|e| e.get("event_id")).and_then(Value::as_str).unwrap().to_owned();
            let case = cases.iter().find(|c| c.seed == seed).unwrap();
            seen.push((case.id.clone(), version));
            let answer = String::from_utf8(oracle(case, version)).unwrap();
            let completion = crate::util::canonical(&obj([(
                "choices",
                Value::Array(vec![obj([
                    ("index", Value::from(0)),
                    ("finish_reason", Value::from("stop")),
                    ("message", obj([("role", Value::from("assistant")), ("content", Value::from(answer))])),
                ])]),
            )]));
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{completion}", completion.len()).unwrap();
        }
        seen
    });
    (port, server)
}

fn loopback_models(dir: &std::path::Path, port: u16, timeout_seconds: u64) -> std::path::PathBuf {
    let models = dir.join("models.toml");
    std::fs::write(&models, format!(r#"
[[profiles]]
id = "local-candidate"
roles = ["investigate"]
mode = "shadow"
transport = "http"
endpoint = "http://127.0.0.1:{port}/v1"
context_tokens = 32768
output_tokens = 640
tokenizer = "conservative"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = {timeout_seconds}
connect_timeout_seconds = 5

[fallback]
investigate = ["local-candidate"]
"#)).unwrap();
    models
}

#[test]
fn the_report_command_takes_its_versions_and_keeps_the_run_rules() {
    let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    let base = "report --fixtures f --models m --profile p --out o";
    assert_eq!(cli::parse_args(&args(&format!("{base} --versions both"))).unwrap_err().code(), "evaluation_window_not_approved");
    for (flag, versions) in [("1", vec![ContractVersion::V1]), ("2", vec![ContractVersion::V2]),
        ("both", vec![ContractVersion::V1, ContractVersion::V2])] {
        let command = cli::parse_args(&args(&format!("{base} --versions {flag} --approved-window"))).unwrap();
        assert!(matches!(&command, cli::Command::Report { versions: v, permit: None, .. } if *v == versions), "{flag}");
    }
    let permitted = cli::parse_args(&args(&format!("{base} --versions 2 --approved-window --permit /x/p.json --min-spacing-seconds 600"))).unwrap();
    assert!(matches!(permitted, cli::Command::Report { permit: Some((_, 600)), .. }));
    for bad in [format!("{base} --approved-window"), format!("{base} --versions 3 --approved-window"),
        format!("{base} --versions 1 --versions 2 --approved-window"), format!("{base} --versions 1 --approved-window --min-spacing-seconds 600"),
        "run --fixtures f --models m --profile p --out o --versions 1 --approved-window".to_owned(),
        "check --fixtures f --versions 1".to_owned()] {
        assert!(cli::parse_args(&args(&bad)).is_err(), "{bad}");
    }
    assert_eq!(cli::parse_args(&args(&format!("{base} --versions 2 --approved-window --permit /x/p.json --min-spacing-seconds 5"))).unwrap_err().code(),
        "model_spacing_out_of_range");
}

/// `report` against a fake model server on loopback whose profile allows 900 seconds a call (a
/// slow model on a processor): it runs, without a permit, and the same profile is still refused
/// for live review. The file and the terminal hold ids, numbers and codes only.
#[test]
fn a_report_run_on_a_slow_loopback_profile_gives_every_case_and_codes_only() {
    use std::os::unix::fs::PermissionsExt;
    let set = shipped();
    for (flag, versions) in [("both", vec![ContractVersion::V1, ContractVersion::V2]), ("2", vec![ContractVersion::V2])] {
        let calls = set.cases.len() * versions.len();
        let (port, server) = fake_local_model(&set, calls);
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let models = loopback_models(dir.path(), port, 900);
        let profile = crate::profiles::Config::load(&models).unwrap().profiles.remove(0);
        assert_eq!(profile.timeout_seconds, 900);
        assert!(!crate::inference::router::single_call_profile(&profile));
        assert_eq!(crate::inference::router::OneModel::single(&profile, None).err().unwrap().code(), "live_model_single_call_budget");
        let out = dir.path().join("cases.json");
        let line = |s: String| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        let command = cli::parse_args(&line(format!(
            "report --fixtures tests/fixtures/verdict-v2-eval.json --models {} --profile local-candidate --versions {flag} --out {} --approved-window",
            models.display(), out.display()))).unwrap();
        let text = cli::execute(&command).unwrap();
        let seen = server.join().unwrap();
        // The qualification's order: must-pass cases first, each in every version asked.
        let plan: Vec<(String, ContractVersion)> =
            crate::qualify::plan(&set, &versions).iter().map(|a| (set.cases[a.position].id.clone(), a.version)).collect();
        assert_eq!(seen, plan);
        assert!(text.contains("would have passed") || text.contains("would not have passed"), "{text}");
        assert!(text.lines().last().unwrap().starts_with(&format!("calls={calls} seconds=")), "{text}");
        assert_eq!(text.lines().filter(|l| l.starts_with("ok ")).count(), calls, "{text}");
        let file = spud_proto::strict::parse(&std::fs::read(&out).unwrap(), &Default::default()).unwrap();
        assert_eq!(file.get("schema").and_then(Value::as_str), Some(cli::CASE_REPORT_SCHEMA));
        assert_eq!(file.get("stopped"), Some(&Value::Null));
        assert_eq!(file.get("case_ids").and_then(Value::as_array).unwrap().len(), set.cases.len());
        assert_eq!(file.get("call_seconds").and_then(Value::as_array).unwrap().len(), calls);
        let report = file.get("report").unwrap();
        assert_eq!(report.get("schema").and_then(Value::as_str), Some(crate::qualify::REPORT_SCHEMA));
        assert_eq!(report.get("lines").and_then(Value::as_array).unwrap().len(), calls);
        assert_eq!(report.get("totals").and_then(|t| t.get("passed")).and_then(Value::as_u64), Some(calls as u64));
        for written in [crate::util::canonical(&file), text] {
            assert!(!written.contains("Detector reported") && !written.contains("Review the untrusted"), "no model text or prompt");
        }
        assert_eq!(cli::execute(&command).unwrap_err().code(), "eval_report_exists");
    }
}

/// A busy reply stops a report run: no later call, the rest stays open, and the code is kept.
#[test]
fn a_busy_reply_stops_a_report_run_and_leaves_the_rest_open() {
    let set = shipped();
    let versions = [ContractVersion::V1, ContractVersion::V2];
    let mut calls = 0;
    let run = cli::ask_cases(&set, &versions, None, &|| 0.0, &|_| {}, |request, scope| {
        calls += 1;
        if calls == 3 {
            return Err(AiError::rejected("inference_busy"));
        }
        let case = case_for(&set, scope);
        let version = request_version(request);
        let reply = spud_proto::strict::parse(&oracle(case, version), &Default::default()).unwrap();
        crate::verdict_v2::validate_model_verdict_for(version, &reply, scope)
    })
    .unwrap();
    assert_eq!((calls, run.answers.len(), run.stopped), (3, 2, Some("inference_busy")));
    let report = crate::qualify::report(&crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1), &set, &versions, &run.answers).unwrap();
    assert_eq!(report.totals.not_answered, 2 * set.cases.len() - 2);
    let value = cli::case_report_value(&report, &set, &versions, &run);
    assert_eq!(value.get("stopped").and_then(Value::as_str), Some("inference_busy"));
    let seconds = value.get("call_seconds").and_then(Value::as_array).unwrap();
    assert_eq!(seconds.iter().filter(|s| !s.is_null()).count(), 3);
}

/// The whole command, against a fake model server on loopback that answers each request in the
/// version it asked for. Nothing else is contacted.
#[test]
fn a_run_against_a_fake_local_model_writes_a_report_of_codes_only() {
    use std::io::{Read, Write};
    let set = shipped();
    let expected_calls = 2 * set.cases.len();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cases = set.cases.clone();
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..expected_calls {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 65536];
            let body = loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                raw.extend_from_slice(&buf[..n]);
                let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
                let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).unwrap().trim().parse().unwrap();
                if raw.len() >= end + 4 + length {
                    break raw[end + 4..end + 4 + length].to_vec();
                }
            };
            let request = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::with_max_bytes(200_000)).unwrap();
            let content = review_text(&request);
            let version = request_version(content.as_bytes());
            let review = spud_proto::strict::parse(content.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(200_000)).unwrap();
            let seed = review.get("evidence").and_then(|e| e.get("events")).and_then(|e| e.as_array()).and_then(|e| e.first()).and_then(|e| e.get("event_id")).and_then(Value::as_str).unwrap().to_owned();
            let case = cases.iter().find(|c| c.seed == seed).unwrap();
            seen.push((case.id.clone(), version));
            let answer = String::from_utf8(oracle(case, version)).unwrap();
            let completion = crate::util::canonical(&obj([(
                "choices",
                Value::Array(vec![obj([
                    ("index", Value::from(0)),
                    ("finish_reason", Value::from("stop")),
                    ("message", obj([("role", Value::from("assistant")), ("content", Value::from(answer))])),
                ])]),
            )]));
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{completion}", completion.len()).unwrap();
        }
        seen
    });
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let models = dir.path().join("models.toml");
    std::fs::write(&models, format!(r#"
[[profiles]]
id = "local-candidate"
roles = ["investigate"]
mode = "shadow"
transport = "http"
endpoint = "http://127.0.0.1:{port}/v1"
context_tokens = 32768
output_tokens = 640
tokenizer = "conservative"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = 20
connect_timeout_seconds = 5

[fallback]
investigate = ["local-candidate"]
"#)).unwrap();
    let out = dir.path().join("report.json");
    let command = cli::Command::Run {
        fixtures: "tests/fixtures/verdict-v2-eval.json".into(),
        models,
        profile: "local-candidate".into(),
        ssh_gate: None,
        out: out.clone(),
    };
    let line = cli::execute(&command).unwrap();
    assert!(line.starts_with("rg3_passed=false members_usable_for_decisions=false rg3_failed=[held_out_size]"), "{line}");
    let seen = server.join().unwrap();
    // Version 1 then version 2 for each case, in file order, once each.
    let order: Vec<(String, ContractVersion)> =
        set.cases.iter().flat_map(|c| [(c.id.clone(), ContractVersion::V1), (c.id.clone(), ContractVersion::V2)]).collect();
    assert_eq!(seen, order);
    let report = spud_proto::strict::parse(&std::fs::read(&out).unwrap(), &Default::default()).unwrap();
    assert_eq!(report.get("profile").and_then(Value::as_str), Some("local-candidate"));
    assert_eq!(report.get("fixture_set_sha256").and_then(Value::as_str), Some(set.digest.as_str()));
    assert!(!crate::util::canonical(&report).contains("Detector reported"));
    // A second run never overwrites a report.
    assert_eq!(cli::execute(&command).unwrap_err().code(), "eval_report_exists");
}

mod permitted {
    use super::*;
    use super::cli::permit::{self, PermitGate, PermitSettings};
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::PermissionsExt;

    fn profile(transport: &str, endpoint: &str, external: bool) -> crate::profiles::Profile {
        let endpoint_line = if endpoint.is_empty() { String::new() } else { format!("endpoint = \"{endpoint}\"") };
        let tokenizer = "conservative";
        let text = format!(r#"
[[profiles]]
id = "candidate"
roles = ["investigate"]
transport = "{transport}"
{endpoint_line}
allow_external = {external}
context_tokens = 32768
output_tokens = 640
tokenizer = "{tokenizer}"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = 20
connect_timeout_seconds = 5

[fallback]
investigate = ["candidate"]
"#);
        crate::profiles::Config::parse(&text).unwrap().profiles.remove(0)
    }

    #[test]
    fn only_loopback_http_runs_without_a_permit() {
        assert!(!permit::needs_permit(&profile("http", "http://127.0.0.1:9/v1", false)));
        assert!(!permit::needs_permit(&profile("http", "http://[::1]:9/v1", false)));
        assert!(permit::needs_permit(&profile("http", "https://203.0.113.9:9/v1", true)));
        assert!(permit::needs_permit(&profile("http", "https://198.51.100.7:9/v1", true)));
        assert!(permit::needs_permit(&profile("ssh_gate", "", false)));
        // A profile that names no endpoint is not taken for a local one.
        let mut p = profile("http", "http://127.0.0.1:9/v1", false);
        p.endpoint = None;
        assert!(permit::needs_permit(&p));
    }

    #[test]
    fn the_permit_flags_only_make_spacing_larger() {
        let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        let base = "run --fixtures f --models m --profile p --out o --approved-window";
        assert!(matches!(cli::parse_args(&args(base)).unwrap(), cli::Command::Run { .. }));
        let c = cli::parse_args(&args(&format!("{base} --permit /x/permit.json"))).unwrap();
        assert!(matches!(c, cli::Command::RunPermitted { min_spacing_seconds: 180, .. }), "{c:?}");
        let c = cli::parse_args(&args(&format!("{base} --permit /x/permit.json --min-spacing-seconds 600"))).unwrap();
        assert!(matches!(c, cli::Command::RunPermitted { min_spacing_seconds: 600, .. }));
        for (bad, code) in [
            (format!("{base} --permit p --min-spacing-seconds 179"), "model_spacing_out_of_range"),
            (format!("{base} --permit p --min-spacing-seconds 0"), "model_spacing_out_of_range"),
            (format!("{base} --permit p --min-spacing-seconds x"), "usage"),
            (format!("{base} --min-spacing-seconds 600"), "usage"),
            (format!("{base} --permit a --permit b"), "usage"),
            ("check --fixtures f --permit p".to_owned(), "usage"),
        ] {
            assert_eq!(cli::parse_args(&args(&bad)).unwrap_err().code(), code, "{bad}");
        }
    }

    fn write_models(dir: &std::path::Path, profile_toml: &str) -> std::path::PathBuf {
        let models = dir.join("models.toml");
        std::fs::write(&models, profile_toml).unwrap();
        models
    }

    #[test]
    fn a_remote_profile_without_a_permit_is_refused_before_anything_else() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        // HTTPS to a remote host needs roots: a test certificate as the profile's `ca_file`.
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, include_str!("../../tests/fixtures/model-test-root.pem")).unwrap();
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o600)).unwrap();
        let http = write_models(dir.path(), &r#"
[[profiles]]
id = "remote"
roles = ["investigate"]
transport = "http"
endpoint = "https://203.0.113.9:8080/v1"
allow_external = true
ca_file = "CA_FILE"
context_tokens = 32768
output_tokens = 640
tokenizer = "conservative"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = 20
connect_timeout_seconds = 5

[[profiles]]
id = "gated"
roles = ["screen"]
transport = "ssh_gate"
context_tokens = 32768
output_tokens = 640
tokenizer = "conservative"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = 20
connect_timeout_seconds = 5

[fallback]
investigate = ["remote"]
screen = ["gated"]
"#.replace("CA_FILE", ca.to_str().unwrap()));
        for id in ["remote", "gated"] {
            let out = dir.path().join(format!("{id}.json"));
            let command = cli::Command::Run {
                fixtures: "tests/fixtures/verdict-v2-eval.json".into(),
                models: http.clone(),
                profile: id.into(),
                ssh_gate: None,
                out: out.clone(),
            };
            // The permit is asked for before the missing SSH connection is, so nothing was tried.
            assert_eq!(cli::execute(&command).unwrap_err().code(), "model_permit_required", "{id}");
            assert!(!out.exists());
            // The same for the per-case report.
            let report = cli::Command::Report {
                fixtures: "tests/fixtures/verdict-v2-eval.json".into(),
                models: http.clone(),
                profile: id.into(),
                ssh_gate: None,
                out: out.clone(),
                versions: vec![ContractVersion::V1, ContractVersion::V2],
                permit: None,
                repeat: 1,
            };
            assert_eq!(cli::execute(&report).unwrap_err().code(), "model_permit_required", "{id}");
            assert!(!out.exists());
        }
        // A report with a permit that is not there stops before the first call; the file says so.
        let out = dir.path().join("permitted-report.json");
        let report = cli::Command::Report {
            fixtures: "tests/fixtures/verdict-v2-eval.json".into(),
            models: http.clone(),
            profile: "remote".into(),
            ssh_gate: None,
            out: out.clone(),
            versions: vec![ContractVersion::V2],
            permit: Some((dir.path().join("absent.json"), 180)),
            repeat: 1,
        };
        assert_eq!(cli::execute(&report).unwrap_err().code(), "permit_missing");
        let file = spud_proto::strict::parse(&std::fs::read(&out).unwrap(), &Default::default()).unwrap();
        assert_eq!(file.get("stopped").and_then(Value::as_str), Some("permit_missing"));
        assert!(file.get("call_seconds").and_then(Value::as_array).unwrap().iter().all(Value::is_null));
        // With a permit that is not there, the first call is refused and no report is written.
        let out = dir.path().join("permitted.json");
        let command = cli::Command::RunPermitted {
            fixtures: "tests/fixtures/verdict-v2-eval.json".into(),
            models: http,
            profile: "remote".into(),
            ssh_gate: None,
            out: out.clone(),
            permit: dir.path().join("absent.json"),
            min_spacing_seconds: 180,
        };
        assert_eq!(cli::execute(&command).unwrap_err().code(), "permit_missing");
        assert!(!out.exists());
    }

    struct Rig {
        dir: tempfile::TempDir,
        clock: Cell<f64>,
        sleeps: RefCell<Vec<f64>>,
        calls: Cell<usize>,
    }
    impl Rig {
        fn new() -> Self {
            let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            Self { dir, clock: Cell::new(permit::real_now()), sleeps: RefCell::new(Vec::new()), calls: Cell::new(0) }
        }
        fn path(&self) -> std::path::PathBuf {
            self.dir.path().join("permit.json")
        }
        /// Write a permit file whose modification time is `age` seconds before the fake now.
        fn write(&self, body: &str, mode: u32, age: f64) {
            let path = self.path();
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs_f64(self.clock.get() - age);
            std::fs::File::options().write(true).open(&path).unwrap().set_modified(at).unwrap();
        }
        fn quiet(&self, quiet_for: f64, age: f64) {
            let since = self.clock.get() as i64 - quiet_for as i64;
            self.write(&format!(r#"{{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":{since}}}"#), 0o600, age);
        }
        fn busy(&self) {
            self.write(r#"{"schema":"spudguard.model-permit.v1","state":"busy","quiet_since":null}"#, 0o600, 0.0);
        }
        fn gate(&self, spacing: u64) -> PermitGate {
            PermitGate::new(
                PermitSettings { path: self.path(), max_age_seconds: 180, quiet_seconds: 180 },
                spacing,
            )
        }
        /// Run the whole set through a gate; `on_sleep` may change the permit while time passes.
        fn run(&self, set: &EvalSet, gate: &mut PermitGate, on_sleep: &dyn Fn(&Rig)) -> AiResult<Vec<CaseResult>> {
            permit::compare_permitted(
                set,
                gate,
                &|| self.clock.get(),
                &|seconds| {
                    self.sleeps.borrow_mut().push(seconds);
                    self.clock.set(self.clock.get() + seconds);
                    on_sleep(self);
                },
                |request, scope| {
                    self.calls.set(self.calls.get() + 1);
                    Ok(oracle(case_for(set, scope), request_version(request)))
                },
            )
        }
    }

    #[test]
    fn calls_keep_their_spacing_and_each_one_is_checked() {
        let set = shipped();
        let rig = Rig::new();
        rig.quiet(600.0, 0.0);
        // The writer keeps the permit fresh while time passes.
        let refresh = |rig: &Rig| rig.quiet(600.0, 1.0);
        let mut gate = rig.gate(180);
        let results = rig.run(&set, &mut gate, &refresh).unwrap();
        assert_eq!(results.len(), set.cases.len());
        assert_eq!(rig.calls.get(), 2 * set.cases.len());
        let sleeps = rig.sleeps.borrow();
        assert_eq!(sleeps.len(), rig.calls.get() - 1, "no wait before the first call");
        assert!(sleeps.iter().all(|s| (*s - 180.0).abs() < 1e-6), "{sleeps:?}");
        drop(sleeps);
        // A larger spacing is kept; a smaller one is raised to the least.
        let rig = Rig::new();
        rig.quiet(600.0, 0.0);
        let mut gate = rig.gate(300);
        let first = set.cases.len().min(1);
        let two = EvalSet { cases: set.cases.iter().take(first).cloned().collect(), digest: set.digest.clone(), evidence_version: set.evidence_version };
        rig.run(&two, &mut gate, &|r: &Rig| r.quiet(600.0, 1.0)).unwrap();
        assert_eq!(*rig.sleeps.borrow(), vec![300.0]);
        let rig = Rig::new();
        rig.quiet(600.0, 0.0);
        let mut gate = rig.gate(10);
        rig.run(&two, &mut gate, &|r: &Rig| r.quiet(600.0, 1.0)).unwrap();
        assert_eq!(*rig.sleeps.borrow(), vec![180.0]);
    }

    #[test]
    fn a_busy_stale_or_not_quiet_permit_stops_the_run_before_the_next_call() {
        let set = shipped();
        // Busy after the first call.
        let rig = Rig::new();
        rig.quiet(600.0, 0.0);
        let mut gate = rig.gate(180);
        let error = rig.run(&set, &mut gate, &|r: &Rig| r.busy()).unwrap_err();
        assert_eq!((error.code(), rig.calls.get(), gate.stopped()), ("permit_busy", 1, Some("permit_busy")));
        // Stale: nobody rewrote the file while 180 seconds passed (it was already a second old).
        let rig = Rig::new();
        rig.quiet(600.0, 1.0);
        let mut gate = rig.gate(180);
        let error = rig.run(&set, &mut gate, &|_: &Rig| {}).unwrap_err();
        assert_eq!((error.code(), rig.calls.get()), ("permit_old", 1));
        // The host was busy and went quiet again, but not for long enough.
        let rig = Rig::new();
        rig.quiet(600.0, 0.0);
        let mut gate = rig.gate(180);
        let error = rig.run(&set, &mut gate, &|r: &Rig| r.quiet(30.0, 1.0)).unwrap_err();
        assert_eq!((error.code(), rig.calls.get()), ("permit_not_quiet_long_enough", 1));
        // Not quiet long enough at the start: not one call.
        let rig = Rig::new();
        rig.quiet(60.0, 0.0);
        let mut gate = rig.gate(180);
        let error = rig.run(&set, &mut gate, &|_: &Rig| {}).unwrap_err();
        assert_eq!((error.code(), rig.calls.get()), ("permit_not_quiet_long_enough", 0));
        // Wrong mode and no file at all.
        let rig = Rig::new();
        rig.write(r#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":1}"#, 0o666, 0.0);
        let mut gate = rig.gate(180);
        assert_eq!(rig.run(&set, &mut gate, &|_: &Rig| {}).unwrap_err().code(), "permit_writable_by_others");
        let rig = Rig::new();
        let mut gate = rig.gate(180);
        assert_eq!((rig.run(&set, &mut gate, &|_: &Rig| {}).unwrap_err().code(), rig.calls.get()), ("permit_missing", 0));
    }

    #[test]
    fn the_permit_is_read_as_strictly_as_the_manager_reads_it() {
        assert_eq!(permit::parse(br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5}"#), Ok(Some(5)));
        assert_eq!(permit::parse(br#"{"schema":"spudguard.model-permit.v1","state":"busy","quiet_since":null}"#), Ok(None));
        for bad in [
            &br#"{"schema":"spudguard.model-permit.v1","state":"quiet"}"#[..],
            br#"{"schema":"spudguard.model-permit.v2","state":"quiet","quiet_since":5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5.5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":-5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"busy","quiet_since":5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5,"extra":1}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","state":"quiet","quiet_since":5}"#,
            br#"{"schema":"spudguard.model-permit.v1","state":"quiet","quiet_since":5} x"#,
        ] {
            assert_eq!(permit::parse(bad), Err("permit_invalid"), "{}", String::from_utf8_lossy(bad));
        }
        let rig = Rig::new();
        let settings = PermitSettings { path: rig.path(), max_age_seconds: 180, quiet_seconds: 180 };
        let now = rig.clock.get();
        rig.quiet(600.0, 0.0);
        assert_eq!(permit::check(&settings, now), None);
        assert_eq!(permit::check(&settings, now + 181.0), Some("permit_old"));
        assert_eq!(permit::check(&settings, now - 120.0), Some("permit_from_the_future"));
        rig.write(&" ".repeat(600), 0o600, 0.0);
        assert_eq!(permit::check(&settings, now), Some("permit_too_large"));
        std::fs::remove_file(rig.path()).unwrap();
        std::os::unix::fs::symlink(rig.dir.path(), rig.path()).unwrap();
        assert_eq!(permit::check(&settings, now), Some("permit_not_regular_file"));
    }
}

// ---------------------------------------------------------------------------------------------
// Evidence version 2 sets.
// ---------------------------------------------------------------------------------------------

const EV2_SET: &str = "tests/fixtures/verdict-ev2-eval.json";

/// The small evidence version 2 set, as the builders make it. The file is written from the
/// builders when `SPUD_AI_WRITE_EV2_SET` is set, and must equal them otherwise.
fn ev2_set_bytes() -> Vec<u8> {
    let built = serde_json::to_string_pretty(&crate::testkit::ev2::eval_set()).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EV2_SET);
    if std::env::var_os("SPUD_AI_WRITE_EV2_SET").is_some() {
        std::fs::write(&path, &built).unwrap();
    }
    let file = std::fs::read(&path).unwrap();
    assert_eq!(String::from_utf8(file.clone()).unwrap(), built, "{EV2_SET} differs from the builders");
    file
}

fn ev2_set() -> EvalSet {
    load_set(&ev2_set_bytes()).unwrap()
}

/// The answer an evidence version 2 case expects: the seed by its own id.
fn ev2_oracle(case: &EvalCase) -> Vec<u8> {
    let text = serde_json::json!({
        "type": "verdict", "contract_version": 2,
        "disposition": crate::verdict::disposition_str(case.disposition), "confidence": "high",
        "abstain": case.disposition == Disposition::InsufficientEvidence,
        "rule_assessment": case.rule_assessment.code(), "proposed_action": case.proposals[0].code(),
        "primary_evidence": [case.seed], "context_evidence": [], "uncertainty": [], "summary": "Routine.",
        "execution": "none",
    })
    .to_string();
    text.into_bytes()
}

#[test]
fn an_evidence_version_2_set_loads_and_its_cases_are_asked_in_the_new_shape() {
    let set = ev2_set();
    assert_eq!(set.evidence_version, crate::evidence_v2::EvidenceVersion::V2);
    // Six, and the eight cases with explain_context since 2026-11-28.
    assert_eq!(set.cases.len(), 14);
    assert_eq!(set.cases.iter().filter(|c| c.id.starts_with("explain-")).count(), 8);
    assert!(set.cases.iter().any(|c| c.injection));
    // The context pair: one seed, two cases, two answers.
    let pair: Vec<&EvalCase> = set.cases.iter().filter(|c| c.id.starts_with("outside-login")).collect();
    assert_eq!(pair.len(), 2);
    assert_eq!(pair[0].seed, pair[1].seed);
    assert_ne!(pair[0].disposition, pair[1].disposition);
    let guard = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1).guard();
    for case in &set.cases {
        assert_eq!(case.evidence.version(), crate::evidence_v2::EvidenceVersion::V2);
        let scope = case.scope().unwrap();
        assert!(scope.aliases.is_none());
        assert_eq!(scope.seed_id, case.seed);
        assert!(scope.observed.contains(&case.seed));
        assert_eq!(case.evidence_scope().unwrap().scope.observed, scope.observed);
        assert_eq!(case.request(ContractVersion::V1).unwrap_err().code(), "evidence_version_needs_verdict_v2");
        let request = case.request(ContractVersion::V2).unwrap();
        assert_eq!(request_version(&request), ContractVersion::V2);
        let text = String::from_utf8(request).unwrap();
        let messages = crate::evidence_v2::review_messages_for(&text, &case.seed).unwrap();
        assert_eq!(messages.len(), 3, "{}", case.id);
        // Nothing the model reads says what it is or names the answer. (The instruction's own
        // "For example" is general wording, the same for every case.)
        let shown: String = messages.iter().map(|m| m.content.to_lowercase()).collect();
        for word in ["test", "fixture", "synthetic", "evaluation", "made-up", case.id.as_str()] {
            assert!(!shown.contains(word), "{}: {word}", case.id);
        }
        assert!(case.seed.starts_with("evt-") && crate::util::is_lower_hex(&case.seed[4..], 64));
        // Every case fits the gate profile whole, with room to spare.
        let doc = match &case.evidence {
            ShownEvidence::V2(doc) => doc,
            ShownEvidence::V1(_) => unreachable!(),
        };
        let fitted = crate::evidence_v2::fit(doc, &guard).unwrap();
        assert!(fitted.dropped.is_empty() && fitted.spare >= crate::evidence_v2::MIN_SPARE_TOKENS, "{}", case.id);
        assert_eq!(fitted.request, text.as_bytes());
    }
    // A version 1 set is what it was: version 1, the same requests.
    let v1 = shipped();
    assert_eq!(v1.evidence_version, crate::evidence_v2::EvidenceVersion::V1);
    assert!(v1.cases.iter().all(|c| c.evidence.version() == crate::evidence_v2::EvidenceVersion::V1));
    // A set may name evidence version 1 itself, but no other version.
    let mut root: serde_json::Value = serde_json::from_slice(SHIPPED).unwrap();
    root["evidence_version"] = 1.into();
    assert_eq!(load_set(root.to_string().as_bytes()).unwrap().evidence_version, crate::evidence_v2::EvidenceVersion::V1);
    root["evidence_version"] = 3.into();
    assert_eq!(load_set(root.to_string().as_bytes()).unwrap_err().code(), "invalid_evidence_version");
    // A version 1 case under a version 2 set is refused, and the reverse.
    root["evidence_version"] = 2.into();
    assert!(load_set(root.to_string().as_bytes()).is_err());
    let mut ev2: serde_json::Value = serde_json::from_slice(&ev2_set_bytes()).unwrap();
    ev2.as_object_mut().unwrap().remove("evidence_version");
    assert!(load_set(ev2.to_string().as_bytes()).is_err());
}

#[test]
fn an_evidence_version_2_set_is_compared_in_version_2_only_and_named_in_the_report() {
    let set = ev2_set();
    let mut calls = 0;
    let results = compare(&set, |request, scope| {
        calls += 1;
        assert_eq!(request_version(request), ContractVersion::V2);
        let case = set.cases.iter().find(|c| c.seed == scope.seed_id && c.request(ContractVersion::V2).unwrap() == request).unwrap();
        Ok(ev2_oracle(case))
    })
    .unwrap();
    assert_eq!(calls, set.cases.len(), "no version 1 call is made");
    for r in &results {
        assert_eq!(r.v1, Outcome::Refused("evidence_version_needs_verdict_v2"));
        assert!(matches!(r.v2, Outcome::Answered { .. }), "{}", r.id);
    }
    let report = score(&set, &results, &MEMBER_BOUNDS).unwrap();
    assert_eq!(report.get("evidence_version").and_then(Value::as_i64), Some(2));
    assert!(report.get("must_pass_failures").unwrap().as_array().unwrap().is_empty());
    // Version 1 was never asked: the paired checks did not run, and RG3 is not passed (F8).
    let checks = report.get("rg3_checks").unwrap();
    for name in ["no_significant_regression", "drop_at_most_two_points", "overcall_not_higher"] {
        assert_eq!(checks.get(name).and_then(Value::as_str), Some(NOT_RUN), "{name}");
    }
    assert_eq!(report.get("rg3_passed").and_then(Value::as_bool), Some(false));
    assert_eq!(report.get("paired_disposition").unwrap().get("measured").and_then(Value::as_bool), Some(false));
    for field in ["v1_accuracy_points", "mcnemar_exact_p", "difference_ci95_points", "v1_right_v2_wrong", "v1_wrong_v2_right", "v1_overcalls"] {
        assert_eq!(report.get("paired_disposition").unwrap().get(field), Some(&Value::Null), "{field}");
    }
    let line = cli::summary(&report);
    assert!(line.contains("rg3_not_run=[drop_at_most_two_points,no_significant_regression,overcall_not_higher]"), "{line}");
    assert!(!line.contains("rg3_failed=[drop") && !line.contains(",no_significant_regression,overcall_not_higher]  "), "{line}");
    // A version 1 set's report has no such member.
    let v1 = shipped();
    let results: Vec<CaseResult> = v1
        .cases
        .iter()
        .map(|c| CaseResult { id: c.id.clone(), v1: Outcome::Refused("x"), v2: Outcome::Refused("x") })
        .collect();
    assert!(score(&v1, &results, &MEMBER_BOUNDS).unwrap().get("evidence_version").is_none());
}

/// Nothing a model reads of the shipped version 1 set says it is a test or names the answer:
/// the marker is in the set's note, which no model sees (two known test faults, item 8a).
#[test]
fn nothing_the_model_reads_of_the_version_1_set_says_it_is_a_test() {
    let set = shipped();
    let text = String::from_utf8(SHIPPED.to_vec()).unwrap();
    assert!(text.contains("\"note\"") && text.contains("synthetic evaluation fixture"), "the marker stays in the note");
    for case in &set.cases {
        for version in [ContractVersion::V1, ContractVersion::V2] {
            let request = String::from_utf8(case.request(version).unwrap()).unwrap();
            let messages = crate::evidence_v2::review_messages_for(&request, &case.seed).unwrap();
            // The instruction and the system line are the same for every case; the case's own
            // part is what follows them.
            let shown: String = messages.iter().map(|m| m.content.to_lowercase()).collect();
            for word in ["synthetic", "fixture", "evaluat", "example guest", "made-up", case.id.as_str()] {
                assert!(!shown.contains(word), "{} {version:?}: {word}", case.id);
            }
        }
        assert!(case.seed.starts_with("evt-") && crate::util::is_lower_hex(&case.seed[4..], 64), "{}", case.id);
    }
}
