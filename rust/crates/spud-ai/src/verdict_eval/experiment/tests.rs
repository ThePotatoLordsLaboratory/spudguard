use super::*;
use crate::budget::{CHAR_ESTIMATE, PromptGuard, TokenBudget};
use crate::evidence_v2::{GATE_SYSTEM_EV2, REVIEW_INSTRUCTION_EV2};
use crate::qualify::{Ask, Got};
use crate::verdict_eval::{Split, cli, load_set};
use spud_proto::types::verdict::Disposition;
use std::collections::BTreeMap;

const EV2_FILE: &str = "tests/fixtures/verdict-ev2-eval.json";
const V1_FILE: &str = "tests/fixtures/verdict-v2-eval.json";

fn ev2_json() -> serde_json::Value {
    crate::testkit::ev2::eval_set()
}

fn ev2_set() -> EvalSet {
    load_set(ev2_json().to_string().as_bytes()).unwrap()
}

fn gate_guard() -> PromptGuard<'static> {
    crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1).guard()
}

fn guard_of(context_tokens: u32) -> PromptGuard<'static> {
    PromptGuard::http(
        &CHAR_ESTIMATE,
        TokenBudget { context_tokens, max_completion_tokens: 640, ..crate::profiles::LEGACY_BUDGET },
    )
}

fn doc(case: &EvalCase) -> &crate::evidence_v2::EvidenceV2 {
    match &case.evidence {
        ShownEvidence::V2(doc) => doc,
        ShownEvidence::V1(_) => unreachable!(),
    }
}

/// The answer a case expects, as a model would write it.
fn right_json(case: &EvalCase) -> serde_json::Value {
    serde_json::json!({
        "type": "verdict", "contract_version": 2,
        "disposition": crate::verdict::disposition_str(case.disposition), "confidence": "high",
        "abstain": case.disposition == Disposition::InsufficientEvidence,
        "rule_assessment": case.rule_assessment.code(), "proposed_action": case.proposals[0].code(),
        "primary_evidence": [case.seed], "context_evidence": [], "uncertainty": [], "summary": "Routine.",
        "execution": "none",
    })
}

/// The right answer to a case, as the validated result of a call.
fn right_answer(case: &EvalCase, scope: &VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict> {
    let reply = spud_proto::Value::try_from(right_json(case)).unwrap();
    crate::verdict_v2::validate_model_verdict_for(ContractVersion::V2, &reply, scope)
}

fn parse(bytes: &[u8]) -> Value {
    spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::with_max_bytes(400_000)).unwrap()
}

fn instruction_of(request: &[u8]) -> String {
    parse(request).get("instruction").and_then(Value::as_str).unwrap().to_owned()
}

#[test]
fn an_instruction_file_is_checked_with_one_code_per_reason() {
    let code = |bytes: &[u8]| Instruction::parse(bytes).unwrap_err().code();
    assert_eq!(code(b""), "experiment_instruction_empty");
    assert_eq!(code(b"\n"), "experiment_instruction_empty");
    assert_eq!(code(b" \n \n"), "experiment_instruction_empty");
    assert_eq!(code(b"ok \xff"), "experiment_instruction_not_utf8");
    for bad in [&b"a\tb"[..], b"a\rb\n", b"a\x00", b"a\x7f", b"a\x1bb", "a\u{85}b".as_bytes(), b"a\r\n"] {
        assert_eq!(code(bad), "experiment_instruction_control_character", "{bad:?}");
    }
    let mut big = vec![b'a'; MAX_INSTRUCTION_FILE_BYTES as usize];
    let at_limit = Instruction::parse(&big).unwrap();
    assert_eq!(at_limit.bytes(), MAX_INSTRUCTION_FILE_BYTES as usize);
    big.push(b'\n');
    assert_eq!(code(&big), "experiment_instruction_too_large");
    // One trailing line feed is dropped, no more; inner line feeds stay. The digest and the
    // byte count are of the text used.
    let one = Instruction::parse(b"Line one.\nLine two.\n").unwrap();
    assert_eq!((one.text(), one.bytes()), ("Line one.\nLine two.", 19));
    assert_eq!(one.sha256(), crate::util::sha256_hex(b"Line one.\nLine two."));
    assert_eq!(Instruction::parse(b"Line one.\n\n").unwrap().text(), "Line one.\n");
    assert_eq!(Instruction::parse(b"Line one.").unwrap(), Instruction::parse(b"Line one.\n").unwrap());

    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let read = |path: &std::path::Path| Instruction::read(path).map(|i| i.text().to_owned()).map_err(|e| e.code());
    assert_eq!(read(&dir.path().join("absent.txt")), Err("experiment_instruction_unreadable"));
    assert_eq!(read(dir.path()), Err("experiment_instruction_not_regular_file"));
    let file = dir.path().join("instruction.txt");
    std::fs::write(&file, "Decide with care.\n").unwrap();
    assert_eq!(read(&file), Ok("Decide with care.".to_owned()));
    let link = dir.path().join("link.txt");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(read(&link), Err("experiment_instruction_not_regular_file"));
    let large = dir.path().join("large.txt");
    std::fs::write(&large, vec![b'a'; MAX_INSTRUCTION_FILE_BYTES as usize + 1]).unwrap();
    assert_eq!(read(&large), Err("experiment_instruction_too_large"));
}

/// With the built-in text, an experiment's request, scope and fitting are the normal ones byte
/// for byte; with another text only the instruction differs, and the system line, the evidence
/// and the answer format stay.
#[test]
fn an_experiment_changes_the_instruction_and_nothing_else() {
    let set = ev2_set();
    let guard = gate_guard();
    let built_in = Instruction::parse(REVIEW_INSTRUCTION_EV2.as_bytes()).unwrap();
    let other = Instruction::parse(b"Decide with care.\nneeds_review: a person should look.\n").unwrap();
    for case in &set.cases {
        let normal = case.request(ContractVersion::V2).unwrap();
        let (request, scope, shortened) = request(case, &built_in, &guard).unwrap();
        assert_eq!(request, normal, "{}", case.id);
        assert_eq!(format!("{scope:?}"), format!("{:?}", case.scope().unwrap()), "{}", case.id);
        assert!(!shortened);
        let fitted = crate::evidence_v2::fit(doc(case), &guard).unwrap();
        let with = crate::evidence_v2::fit_with(REVIEW_INSTRUCTION_EV2, doc(case), &guard).unwrap();
        assert_eq!((fitted.request, fitted.dropped, fitted.spare), (with.request, with.dropped, with.spare));

        let (request, scope, shortened) = super::request(case, &other, &guard).unwrap();
        assert!(!shortened, "{}", case.id);
        assert_eq!(format!("{scope:?}"), format!("{:?}", case.scope().unwrap()));
        let (sent, normal) = (parse(&request), parse(&normal));
        assert_eq!(sent.get("instruction").and_then(Value::as_str), Some(other.text()));
        assert_eq!(sent.as_object().unwrap().keys().collect::<Vec<_>>(), normal.as_object().unwrap().keys().collect::<Vec<_>>());
        assert_eq!(sent.get("schema"), normal.get("schema"));
        assert_eq!(sent.get("evidence"), normal.get("evidence"));
        // What the model is shown: the same system line and items, and the same answer format.
        let shown = crate::evidence_v2::review_messages_for(std::str::from_utf8(&request).unwrap(), &case.seed).unwrap();
        let usual = crate::evidence_v2::review_messages_ev2(doc(case));
        assert_eq!(shown.len(), usual.len());
        assert_eq!(shown[0].content, GATE_SYSTEM_EV2);
        assert_eq!(shown[0], usual[0]);
        assert_eq!(shown.get(2), usual.get(2));
        // The second message: the same seed, and the same shown request but for the instruction.
        let (shown_user, usual_user) = (parse(shown[1].content.as_bytes()), parse(usual[1].content.as_bytes()));
        assert_eq!(shown_user.get("untrusted_seed_event"), usual_user.get("untrusted_seed_event"));
        let request_in = |user: &Value| parse(user.get("untrusted_review_request").and_then(Value::as_str).unwrap().as_bytes());
        let (mut shown_request, usual_request) = (request_in(&shown_user), request_in(&usual_user));
        assert_eq!(shown_request.get("instruction").and_then(Value::as_str), Some(other.text()));
        if let Value::Object(map) = &mut shown_request {
            map.insert("instruction".into(), Value::from(REVIEW_INSTRUCTION_EV2));
        }
        assert_eq!(shown_request, usual_request);
        let format = |messages: &[crate::budget::Message]| {
            let scope = crate::inference::gate_request::gate_scope(messages).unwrap();
            crate::inference::gate_request::verdict_format(ContractVersion::V2, scope.as_ref()).unwrap().to_json()
        };
        assert_eq!(format(&shown), format(&usual));
    }
}

/// A longer instruction leaves less room: the document is shortened by the normal steps in the
/// normal order (every document it gives is one the normal fitting gives at some smaller
/// budget), and a document that cannot fit is answered `evidence_over_budget` with no call while
/// the run goes on.
#[test]
fn a_longer_instruction_shortens_the_normal_way_and_a_case_that_cannot_fit_gets_no_call() {
    let set = ev2_set();
    // The built-in text and about 900 tokens more.
    let long = format!("{REVIEW_INSTRUCTION_EV2}\n{}", "Weigh every layer before you answer. ".repeat(80));
    let long = Instruction::parse(long.as_bytes()).unwrap();
    // At the smallest budget (in steps of 16 tokens) at which the long text fits at all, a
    // document with something to leave out is shortened.
    let mut shortened_cases = 0;
    for case in &set.cases {
        let context = (16..8192u32).map(|n| n * 16).find(|n| request(case, &long, &guard_of(*n)).is_ok()).unwrap();
        let guard = guard_of(context);
        let (request, _, shortened) = request(case, &long, &guard).unwrap();
        if !shortened {
            continue;
        }
        shortened_cases += 1;
        let fitted = crate::evidence_v2::fit_with(long.text(), doc(case), &guard).unwrap();
        assert_eq!(request, fitted.request);
        // The built-in text keeps more there: the shortening started earlier.
        let normal_here = crate::evidence_v2::fit(doc(case), &guard).unwrap();
        assert!(normal_here.dropped.len() <= fitted.dropped.len(), "{}", case.id);
        assert_ne!(normal_here.evidence.data(), fitted.evidence.data(), "{}", case.id);
        // The same chain of documents as the normal fitting: found at a smaller budget.
        let normal = (256..context)
            .rev()
            .filter_map(|n| crate::evidence_v2::fit(doc(case), &guard_of(n)).ok())
            .find(|f| f.evidence.data() == fitted.evidence.data())
            .unwrap_or_else(|| panic!("{}: not a document the normal fitting gives", case.id));
        assert_eq!(normal.dropped, fitted.dropped, "{}", case.id);
    }
    assert!(shortened_cases > 0, "the long text shortened nothing");

    // A text near the largest size, at a budget where some cases fit and some do not.
    let huge = Instruction::parse("Weigh every layer before you answer. ".repeat(440).as_bytes()).unwrap();
    let fits_at = |case: &EvalCase| (8..2048u32).map(|n| n * 64).find(|n| request(case, &huge, &guard_of(*n)).is_ok()).unwrap();
    let needed: Vec<u32> = set.cases.iter().map(fits_at).collect();
    let context = *needed.iter().min().unwrap();
    let not_fitting = needed.iter().filter(|n| **n > context).count();
    assert!(not_fitting > 0 && not_fitting < set.cases.len(), "{needed:?}");
    assert_eq!(request(&set.cases[needed.iter().position(|n| *n > context).unwrap()], &huge, &guard_of(context)).unwrap_err().code(), "evidence_over_budget");
    let mut calls = Vec::new();
    let run = cli::run_experiment(&set, &huge, &guard_of(context), None, &|| 0.0, &|_| {}, |request, scope| {
        assert_eq!(instruction_of(request), huge.text());
        calls.push(scope.seed_id.clone());
        let case = set.cases.iter().find(|c| c.seed == scope.seed_id).unwrap();
        right_answer(case, scope)
    })
    .unwrap();
    assert_eq!(run.run.stopped, None);
    assert_eq!(run.not_fitted, not_fitting);
    assert_eq!(calls.len(), set.cases.len() - not_fitting);
    assert_eq!(run.run.seconds.len(), calls.len());
    assert_eq!(run.run.answers.len(), set.cases.len());
    let over = run.run.answers.values().filter(|g| **g == Got::Refused("evidence_over_budget".into())).count();
    assert_eq!(over, not_fitting);
}

/// An experiment's fixture set is never a qualification id, and nothing that looks a receipt up
/// by fixture set matches it.
#[test]
fn an_experiment_set_is_never_a_qualification_id() {
    let set = ev2_set();
    let versions = [ContractVersion::V2];
    let a = Instruction::parse(b"Decide with care.").unwrap();
    let b = Instruction::parse(b"Decide with more care.").unwrap();
    let id = experiment_set_id(&set, &versions, &a);
    assert!(id.starts_with(EXPERIMENT_SET_PREFIX));
    assert!(crate::util::is_lower_hex(&id[EXPERIMENT_SET_PREFIX.len()..], 64));
    assert_ne!(id, experiment_set_id(&set, &versions, &b));
    let mut other = ev2_json();
    other["cases"].as_array_mut().unwrap().pop();
    let other = load_set(other.to_string().as_bytes()).unwrap();
    assert_ne!(id, experiment_set_id(&other, &versions, &a));
    // Even the built-in text gives an experiment id, not the qualification id.
    let built_in = Instruction::parse(REVIEW_INSTRUCTION_EV2.as_bytes()).unwrap();
    let real = crate::qualify::fixture_set_id(&set, &versions);
    for id in [&id, &experiment_set_id(&set, &versions, &built_in)] {
        assert_ne!(*id, real);
        assert_eq!(crate::qualify::set_evidence_version(id), None);
        for configured in [crate::evidence_v2::EvidenceVersion::V1, crate::evidence_v2::EvidenceVersion::V2] {
            assert_eq!(
                crate::qualify::require_evidence_version(id, configured).unwrap_err().code(),
                "qualification_without_this_evidence_version"
            );
        }
    }
    // A run that passed gives a receipt for the qualification id only; a lookup by the
    // experiment's id finds nothing.
    let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
    let answers: BTreeMap<Ask, Got> = crate::qualify::plan(&set, &versions)
        .into_iter()
        .map(|ask| {
            let case = &set.cases[ask.position];
            (ask, Got::from_result(&right_answer(case, &case.scope().unwrap())))
        })
        .collect();
    let judgement = crate::qualify::judge(&profile, &set, &versions, &answers).unwrap();
    let pass = judgement.pass.expect("every answer right");
    assert_eq!(pass.fixture_set(), real);
    let mut receipts = crate::profiles::Qualifications::default();
    receipts.add_pass(&pass);
    assert!(receipts.holds(&profile, &real).unwrap());
    assert!(!receipts.holds(&profile, &id).unwrap());
    // The report of an experiment run names the experiment's id, and the text says what it is.
    let mut report = crate::qualify::report(&profile, &set, &versions, &answers).unwrap();
    report.fixture_set = id.clone();
    let run = cli::ExperimentRun {
        run: cli::CaseRun { answers, ..Default::default() },
        shortened: 0,
        not_fitted: 0,
    };
    let value = cli::experiment_report_value(&report, &set, &run, &a);
    assert_eq!(value.get("report").and_then(|r| r.get("fixture_set")).and_then(Value::as_str), Some(id.as_str()));
    let member = value.get("experiment").unwrap();
    assert_eq!(member.get("instruction_sha256").and_then(Value::as_str), Some(a.sha256()));
    assert_eq!(member.get("instruction_bytes").and_then(Value::as_u64), Some(17));
    assert_eq!(member.get("qualification"), Some(&Value::Bool(false)));
    assert!(header_line(&a).starts_with("EXPERIMENT, NOT A QUALIFICATION: "));
    assert!(header_line(&a).contains(&format!("instruction_sha256={} instruction_bytes=17", a.sha256())));
    // A normal report file has no such member.
    let normal = cli::case_report_value(&report, &set, &versions, &run.run);
    assert!(normal.get("experiment").is_none());
}

#[test]
fn only_report_in_verdict_version_2_takes_an_instruction() {
    let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    let base = "report --fixtures f --models m --profile p --out o --approved-window";
    let command = cli::parse_args(&args(&format!("{base} --versions 2 --experiment-instruction i.txt"))).unwrap();
    assert!(matches!(&command, cli::Command::ReportExperiment { instruction, permit: None, .. } if instruction.as_os_str() == "i.txt"));
    let permitted = cli::parse_args(&args(&format!("{base} --versions 2 --experiment-instruction i --permit p --min-spacing-seconds 600"))).unwrap();
    assert!(matches!(permitted, cli::Command::ReportExperiment { permit: Some((_, 600)), .. }));
    // Without the option a report is what it was.
    assert!(matches!(cli::parse_args(&args(&format!("{base} --versions 2"))).unwrap(), cli::Command::Report { .. }));
    for versions in ["1", "both"] {
        let refused = cli::parse_args(&args(&format!("{base} --versions {versions} --experiment-instruction i"))).unwrap_err();
        assert_eq!(refused.code(), "experiment_needs_verdict_v2");
    }
    for bad in [
        format!("{base} --versions 2 --experiment-instruction i --experiment-instruction j"),
        format!("{base} --versions 2 --experiment-instruction"),
        "run --fixtures f --models m --profile p --out o --approved-window --experiment-instruction i".to_owned(),
        "check --fixtures f --experiment-instruction i".to_owned(),
        "training-export --fixtures f --out o --experiment-instruction i".to_owned(),
        "generate-training --count 1 --seed 1 --out-set s --out-jsonl j --experiment-instruction i".to_owned(),
    ] {
        assert_eq!(cli::parse_args(&args(&bad)).unwrap_err().code(), "usage", "{bad}");
    }
    // Wrong set or bad file: refused before the model configuration is read (it does not exist
    // here) and before any model is contacted; no report file.
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let good = dir.path().join("good.txt");
    std::fs::write(&good, "Decide with care.\n").unwrap();
    let bad = dir.path().join("bad.txt");
    std::fs::write(&bad, "Decide\twith care.\n").unwrap();
    let out = dir.path().join("out.json");
    let experiment = |fixtures: &str, instruction: &std::path::Path| cli::Command::ReportExperiment {
        fixtures: fixtures.into(),
        models: dir.path().join("absent-models.toml"),
        profile: "p".into(),
        ssh_gate: None,
        out: out.clone(),
        permit: None,
        instruction: instruction.to_path_buf(),
        repeat: 1,
    };
    assert_eq!(cli::execute(&experiment(V1_FILE, &good)).unwrap_err().code(), "experiment_needs_evidence_v2");
    assert_eq!(cli::execute(&experiment(EV2_FILE, &bad)).unwrap_err().code(), "experiment_instruction_control_character");
    assert_eq!(cli::execute(&experiment(EV2_FILE, &dir.path().join("absent.txt"))).unwrap_err().code(), "experiment_instruction_unreadable");
    // With a good file and set, the next thing read is the model configuration.
    assert_ne!(cli::execute(&experiment(EV2_FILE, &good)).unwrap_err().code(), "experiment_instruction_unreadable");
    assert!(!out.exists());
}

/// A fake model server on loopback that answers `cases` (in the order they will be asked) each
/// with its expected answer, and gives back the instruction of every request.
fn fake_ev2_model(cases: Vec<EvalCase>) -> (u16, std::thread::JoinHandle<Vec<String>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for case in &cases {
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
            let request = parse(&body);
            let messages = request.get("messages").and_then(Value::as_array).unwrap();
            assert_eq!(messages[0].get("content").and_then(Value::as_str), Some(GATE_SYSTEM_EV2));
            let user = messages[1].get("content").and_then(Value::as_str).unwrap();
            let user = parse(user.as_bytes());
            let seed = user.get("untrusted_seed_event").and_then(|s| s.get("event_id")).and_then(Value::as_str).unwrap();
            assert_eq!(seed, case.seed);
            let shown = user.get("untrusted_review_request").and_then(Value::as_str).unwrap();
            seen.push(instruction_of(shown.as_bytes()));
            let completion = serde_json::json!({"choices": [{"index": 0, "finish_reason": "stop",
                "message": {"role": "assistant", "content": right_json(case).to_string()}}]})
            .to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{completion}", completion.len()).unwrap();
        }
        seen
    });
    (port, server)
}

/// The whole command against a fake model on loopback: the file's text is the instruction of
/// every request, the file and the text say it is an experiment, and the same run without the
/// option is the normal report with the built-in text and no `experiment` member.
#[test]
fn an_experiment_run_sends_the_file_text_and_says_it_is_not_a_qualification() {
    use std::os::unix::fs::PermissionsExt;
    let set = load_set(&std::fs::read(EV2_FILE).unwrap()).unwrap();
    let versions = [ContractVersion::V2];
    let ordered: Vec<EvalCase> = crate::qualify::plan(&set, &versions).iter().map(|a| set.cases[a.position].clone()).collect();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let instruction = dir.path().join("instruction.txt");
    let text = "Weigh each layer.\nneeds_review when a person should look.";
    std::fs::write(&instruction, format!("{text}\n")).unwrap();
    let digest = crate::util::sha256_hex(text.as_bytes());
    let line = |s: String| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    for experiment in [true, false] {
        let (port, server) = fake_ev2_model(ordered.clone());
        let models = dir.path().join(format!("models-{experiment}.toml"));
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
timeout_seconds = 60
connect_timeout_seconds = 5

[fallback]
investigate = ["local-candidate"]
"#)).unwrap();
        let out = dir.path().join(format!("report-{experiment}.json"));
        let option = if experiment { format!(" --experiment-instruction {}", instruction.display()) } else { String::new() };
        let command = cli::parse_args(&line(format!(
            "report --fixtures {EV2_FILE} --models {} --profile local-candidate --versions 2 --out {} --approved-window{option}",
            models.display(),
            out.display()
        )))
        .unwrap();
        let shown = cli::execute(&command).unwrap();
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), set.cases.len());
        let expected = if experiment { text } else { REVIEW_INSTRUCTION_EV2 };
        assert!(seen.iter().all(|s| s == expected));
        let file = spud_proto::strict::parse(&std::fs::read(&out).unwrap(), &Default::default()).unwrap();
        let fixture_set = file.get("report").and_then(|r| r.get("fixture_set")).and_then(Value::as_str).unwrap();
        assert_eq!(file.get("schema").and_then(Value::as_str), Some(cli::CASE_REPORT_SCHEMA));
        assert!(shown.lines().last().unwrap().starts_with(&format!("calls={} seconds=", set.cases.len())));
        if experiment {
            assert_eq!(shown.lines().next().unwrap(), format!("EXPERIMENT, NOT A QUALIFICATION: instruction_sha256={digest} instruction_bytes={}", text.len()));
            let member = file.get("experiment").unwrap();
            assert_eq!(member.get("instruction_sha256").and_then(Value::as_str), Some(digest.as_str()));
            assert_eq!(member.get("instruction_bytes").and_then(Value::as_u64), Some(text.len() as u64));
            assert_eq!(member.get("cases_shortened_to_fit").and_then(Value::as_u64), Some(0));
            assert_eq!(member.get("cases_not_fitted").and_then(Value::as_u64), Some(0));
            assert!(fixture_set.starts_with(EXPERIMENT_SET_PREFIX));
            assert_eq!(crate::qualify::set_evidence_version(fixture_set), None);
        } else {
            assert!(!shown.contains("EXPERIMENT"));
            assert!(file.get("experiment").is_none());
            assert_eq!(fixture_set, crate::qualify::fixture_set_id(&set, &versions));
        }
        // Codes and digests only: never the instruction or the model's text.
        for written in [crate::util::canonical(&file), shown] {
            assert!(!written.contains("Weigh each layer") && !written.contains("Review the untrusted") && !written.contains("Routine."));
        }
    }
}

/// A set with no must-pass case (a practice set of real, labelled cases is all held out):
/// `check`, `report` (and an experiment) and `run`'s scoring give counts of zero, no division by
/// zero, and finite numbers.
#[test]
fn a_set_without_must_pass_cases_is_checked_and_reported() {
    let mut json = ev2_json();
    for case in json["cases"].as_array_mut().unwrap() {
        case["split"] = "held_out".into();
    }
    let set = load_set(json.to_string().as_bytes()).unwrap();
    assert!(set.cases.iter().all(|c| c.split == Split::HeldOut));
    let line = cli::describe(&set);
    assert!(line.contains(&format!("cases={} must_pass=0 held_out={}", set.cases.len(), set.cases.len())), "{line}");
    assert!(line.contains("manager_v2_fixture_set=ev2-"), "{line}");
    let versions = [ContractVersion::V2];
    let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
    let instruction = Instruction::parse(b"Decide with care.").unwrap();
    let ask = |case: &EvalCase, scope: &VerdictScope| right_answer(case, scope);
    let case_of = |scope: &VerdictScope, n: usize| set.cases.iter().filter(|c| c.seed == scope.seed_id).nth(n).unwrap().clone();
    // Every answer right, then every answer refused.
    for refuse in [false, true] {
        let mut asked = BTreeMap::<String, usize>::new();
        let run = cli::run_experiment(&set, &instruction, &gate_guard(), None, &|| 0.0, &|_| {}, |_, scope| {
            let n = asked.entry(scope.seed_id.clone()).or_default();
            let case = case_of(scope, *n);
            *n += 1;
            if refuse { Err(crate::error::AiError::rejected("inference_deadline")) } else { ask(&case, scope) }
        })
        .unwrap();
        assert_eq!(run.run.answers.len(), set.cases.len());
        let report = crate::qualify::report(&profile, &set, &versions, &run.run.answers).unwrap();
        assert_eq!((report.totals.must_pass_passed, report.totals.must_pass_failed), (0, 0));
        assert_eq!(report.totals.answered, set.cases.len());
        assert!(report.bounds.iter().all(|b| b.measured.is_some_and(f64::is_finite)));
        // A set with no must-pass case never qualifies (review 2026-11-27, M7), however right.
        assert!(!report.would_have_passed);
        assert!(report.bounds.iter().any(|b| b.name == "must_pass_cases" && b.holds == Some(false)));
        let text = report.render_text();
        assert!(text.contains("must-pass passed 0 failed 0") && !text.contains("NaN"), "{text}");
        assert!(!text.contains(" must "), "{text}");
        let judged = crate::qualify::judge(&profile, &set, &versions, &run.run.answers).unwrap();
        assert_eq!(judged.must_pass_calls, 0);
        assert_eq!(judged.failure.as_ref().map(|f| f.check), Some("must_pass_cases"));
        assert!(judged.pass.is_none());
        // The comparison's scoring (`run`) on the same set.
        let results = crate::verdict_eval::compare(&set, |_, scope| {
            if refuse {
                return Err(crate::error::AiError::rejected("inference_deadline"));
            }
            let case = set.cases.iter().find(|c| c.seed == scope.seed_id).unwrap();
            Ok(right_json(case).to_string().into_bytes())
        })
        .unwrap();
        let scored = crate::verdict_eval::score(&set, &results, &crate::verdict_eval::MEMBER_BOUNDS).unwrap();
        assert_eq!(scored.get("counts").and_then(|c| c.get("must_pass")).and_then(Value::as_u64), Some(0));
        assert!(!crate::util::canonical(&scored).contains("NaN"));
    }
}
