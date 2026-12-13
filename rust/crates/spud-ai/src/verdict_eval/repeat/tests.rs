use super::*;
use crate::qualify::Ask;
use crate::verdict::VerdictScope;
use crate::verdict_eval::{EvalCase, cli, load_set};
use spud_proto::types::verdict::Disposition;
use std::cell::RefCell;

fn set() -> EvalSet {
    load_set(crate::testkit::ev2::eval_set().to_string().as_bytes()).unwrap()
}

/// A validated answer to `case`: the expected one, or (with `wrong`) another disposition with
/// no proposal.
fn answer(case: &EvalCase, scope: &VerdictScope, wrong: bool) -> AiResult<crate::verdict_v2::AnyVerdict> {
    let disposition = match (wrong, case.disposition) {
        (false, d) => d,
        (true, Disposition::NeedsReview) => Disposition::ExpectedActivity,
        (true, _) => Disposition::NeedsReview,
    };
    let proposal = if wrong { "none" } else { case.proposals[0].code() };
    let reply = serde_json::json!({
        "type": "verdict", "contract_version": 2,
        "disposition": crate::verdict::disposition_str(disposition), "confidence": "high",
        "abstain": disposition == Disposition::InsufficientEvidence,
        "rule_assessment": case.rule_assessment.code(), "proposed_action": proposal,
        "primary_evidence": [case.seed], "context_evidence": [], "uncertainty": [], "summary": "As shown.",
        "execution": "none",
    });
    crate::verdict_v2::validate_model_verdict_for(ContractVersion::V2, &Value::try_from(reply).unwrap(), scope)
}

const V2: [ContractVersion; 1] = [ContractVersion::V2];

/// The plan's asks, and a caller that answers call `k` (counted from 0 over every pass) for the
/// plan's ask `k mod n`, wrong where `wrong_at` says, busy where `busy_at` says. It records the
/// asks it was called for.
#[allow(clippy::type_complexity)]
fn caller<'a>(
    set: &'a EvalSet,
    wrong_at: &'a [usize],
    busy_at: Option<usize>,
    seen: &'a RefCell<Vec<Ask>>,
) -> impl FnMut(&[u8], &VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict> + 'a {
    let asks = plan(set, &V2);
    move |_request, scope| {
        let k = seen.borrow().len();
        let ask = asks[k % asks.len()];
        seen.borrow_mut().push(ask);
        assert_eq!(scope.seed_id, set.cases[ask.position].seed, "the request is the planned case's");
        if busy_at == Some(k) {
            return Err(AiError::rejected("inference_busy"));
        }
        answer(&set.cases[ask.position], scope, wrong_at.contains(&k))
    }
}

#[test]
fn three_passes_ask_the_whole_plan_three_times_and_count_what_moved() {
    let set = set();
    let asks = plan(&set, &V2);
    let n = asks.len();
    assert!(n >= 4);
    // Pass 2 answers the first call wrong, pass 3 the second; pass 1 is all right.
    let seen = RefCell::new(Vec::new());
    let (first, more) = cli::ask_cases_repeated(&set, &V2, 3, None, &|| 0.0, &|_| {}, caller(&set, &[n, 2 * n + 1], None, &seen)).unwrap();
    // The passes run one after another over the whole plan: the repeats of a case are spread.
    let order: Vec<Ask> = asks.iter().chain(&asks).chain(&asks).copied().collect();
    assert_eq!(*seen.borrow(), order);
    assert_eq!(more.len(), 2);
    // The first pass is exactly a one-pass run.
    let once = RefCell::new(Vec::new());
    let plain = cli::ask_cases(&set, &V2, None, &|| 0.0, &|_| {}, caller(&set, &[], None, &once)).unwrap();
    assert_eq!(first.answers, plain.answers);
    assert_eq!(first.stopped, None);
    let summary = summarize(&set, &V2, 3, &[&first, &more[0], &more[1]]).unwrap();
    assert_eq!(summary.passes_complete, 3);
    assert_eq!(summary.lines.len(), n);
    assert_eq!(summary.lines[0], RepeatLine { asked: 3, passed: 2, same: false });
    assert_eq!(summary.lines[1], RepeatLine { asked: 3, passed: 2, same: false });
    assert!(summary.lines[2..].iter().all(|l| *l == RepeatLine { asked: 3, passed: 3, same: true }));
    assert_eq!((summary.differed, summary.passed_every_time), (2, n - 2));
    assert_eq!(
        summary.text_line(),
        format!("repeat 3: passes complete 3 of 3; answers differed on 2 of {n}; passed every time {} of {n}", n - 2)
    );
    let value = summary.to_value();
    assert_eq!(value.get("differed").and_then(Value::as_u64), Some(2));
    assert_eq!(value.get("lines").and_then(Value::as_array).map(Vec::len), Some(n));
    // One pass: nothing more is asked.
    let seen = RefCell::new(Vec::new());
    let (_, more) = cli::ask_cases_repeated(&set, &V2, 1, None, &|| 0.0, &|_| {}, caller(&set, &[], None, &seen)).unwrap();
    assert!(more.is_empty());
    assert_eq!(seen.borrow().len(), n);
}

#[test]
fn a_busy_reply_in_a_later_pass_ends_the_run_and_the_summary_says_how_far_it_got() {
    let set = set();
    let n = plan(&set, &V2).len();
    let seen = RefCell::new(Vec::new());
    let (first, more) =
        cli::ask_cases_repeated(&set, &V2, 3, None, &|| 0.0, &|_| {}, caller(&set, &[], Some(n + 2), &seen)).unwrap();
    // The busy call was the last one made; the third pass never started.
    assert_eq!(seen.borrow().len(), n + 3);
    assert_eq!((first.stopped, first.answers.len()), (None, n));
    assert_eq!(more.len(), 1);
    assert_eq!((more[0].stopped, more[0].answers.len()), (Some("inference_busy"), 2));
    let summary = summarize(&set, &V2, 3, &[&first, &more[0]]).unwrap();
    assert_eq!(summary.passes_complete, 1);
    assert_eq!(summary.lines.iter().map(|l| l.asked).collect::<Vec<_>>()[..3], [2, 2, 1]);
    assert!(summary.lines.iter().all(|l| l.same && l.passed == l.asked));
    assert_eq!((summary.differed, summary.passed_every_time), (0, 0));
    // A busy reply in the first pass: no later pass at all.
    let seen = RefCell::new(Vec::new());
    let (first, more) = cli::ask_cases_repeated(&set, &V2, 3, None, &|| 0.0, &|_| {}, caller(&set, &[], Some(1), &seen)).unwrap();
    assert_eq!((first.stopped, first.answers.len(), more.len()), (Some("inference_busy"), 1, 0));
}

#[test]
fn an_experiment_fits_once_and_asks_the_same_request_in_every_pass() {
    let set = set();
    let n = plan(&set, &V2).len();
    let instruction = crate::verdict_eval::experiment::Instruction::parse(b"Decide with care.").unwrap();
    let guard = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1).guard();
    let requests = RefCell::new(Vec::new());
    let seen = RefCell::new(Vec::new());
    let mut inner = caller(&set, &[], None, &seen);
    let (run, more) = cli::run_experiment_repeated(&set, &instruction, &guard, 2, None, &|| 0.0, &|_| {}, |request, scope| {
        requests.borrow_mut().push(request.to_vec());
        inner(request, scope)
    })
    .unwrap();
    let once = cli::run_experiment(&set, &instruction, &guard, None, &|| 0.0, &|_| {}, |_, _| Err(AiError::rejected("inference_deadline"))).unwrap();
    assert_eq!((run.shortened, run.not_fitted), (once.shortened, once.not_fitted));
    assert_eq!(more.len(), 1);
    let requests = requests.borrow();
    assert_eq!(requests.len(), 2 * n);
    assert_eq!(requests[..n], requests[n..]);
    assert!(String::from_utf8_lossy(&requests[0]).contains("Decide with care."));
}

#[test]
fn only_report_takes_a_repeat_count_from_one_to_five() {
    let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    let base = "report --fixtures f --models m --profile p --out o --approved-window --versions 2";
    assert!(matches!(cli::parse_args(&args(base)).unwrap(), cli::Command::Report { repeat: 1, .. }));
    for n in 1..=MAX_REPEAT {
        let parsed = cli::parse_args(&args(&format!("{base} --repeat {n}"))).unwrap();
        assert!(matches!(parsed, cli::Command::Report { repeat, .. } if repeat == n));
        let parsed = cli::parse_args(&args(&format!("{base} --repeat {n} --experiment-instruction i"))).unwrap();
        assert!(matches!(parsed, cli::Command::ReportExperiment { repeat, .. } if repeat == n));
    }
    let both = cli::parse_args(&args("report --fixtures f --models m --profile p --out o --approved-window --versions both --repeat 2")).unwrap();
    assert!(matches!(both, cli::Command::Report { repeat: 2, .. }));
    for bad in [
        format!("{base} --repeat 0"),
        format!("{base} --repeat 6"),
        format!("{base} --repeat two"),
        format!("{base} --repeat -1"),
        format!("{base} --repeat 2 --repeat 3"),
        format!("{base} --repeat"),
        "run --fixtures f --models m --profile p --out o --approved-window --repeat 2".to_owned(),
        "check --fixtures f --repeat 2".to_owned(),
        "training-export --fixtures f --out o --repeat 2".to_owned(),
        "generate-training --count 1 --seed 1 --out-set s --out-jsonl j --repeat 2".to_owned(),
    ] {
        assert_eq!(cli::parse_args(&args(&bad)).unwrap_err().code(), "usage", "{bad}");
    }
}

/// A fake model server on loopback for `calls` calls: call `k` gets `answer(k)` as the model's
/// text. Gives the port and the thread, which ends after the last call.
pub(crate) fn serve(calls: usize, answer: impl Fn(usize) -> String + Send + 'static) -> (u16, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for k in 0..calls {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 65536];
            loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                raw.extend_from_slice(&buf[..n]);
                let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
                let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).unwrap().trim().parse().unwrap();
                if raw.len() >= end + 4 + length {
                    break;
                }
            }
            let completion = serde_json::json!({"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": answer(k)}}]}).to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{completion}", completion.len()).unwrap();
        }
    });
    (port, server)
}

/// A loopback model configuration with the one profile `local-candidate`.
pub(crate) fn loopback_models(dir: &std::path::Path, port: u16) -> std::path::PathBuf {
    let models = dir.join("models.toml");
    std::fs::write(&models, format!(r#"
[[profiles]]
id = "local-candidate"
roles = ["investigate"]
mode = "shadow"
transport = "http"
endpoint = "http://127.0.0.1:{port}/v1"
context_tokens = 4096
output_tokens = 640
tokenizer = "conservative"
prompt_format = "chat"
constrained_json = true
concurrency = 1
timeout_seconds = 30
connect_timeout_seconds = 5

[fallback]
investigate = ["local-candidate"]
"#)).unwrap();
    models
}

/// The model's text for a case: its expected answer, or (with `wrong`) another disposition.
fn answer_text(case: &EvalCase, wrong: bool) -> String {
    let disposition = match (wrong, case.disposition) {
        (false, d) => d,
        (true, Disposition::NeedsReview) => Disposition::ExpectedActivity,
        (true, _) => Disposition::NeedsReview,
    };
    serde_json::json!({
        "type": "verdict", "contract_version": 2,
        "disposition": crate::verdict::disposition_str(disposition), "confidence": "high",
        "abstain": disposition == Disposition::InsufficientEvidence,
        "rule_assessment": case.rule_assessment.code(),
        "proposed_action": if wrong { "none" } else { case.proposals[0].code() },
        "primary_evidence": [case.seed], "context_evidence": [], "uncertainty": [], "summary": "As shown.",
        "execution": "none",
    })
    .to_string()
}

/// The whole command against a fake model on loopback: without `--repeat` the file and the text
/// are as they always were (no `repeat` member, no repeat line); with `--repeat 2` the report is
/// the first pass and the file and text add what moved.
#[test]
fn report_with_repeat_writes_the_first_pass_and_what_moved() {
    use std::os::unix::fs::PermissionsExt;
    let file = format!("{}/tests/fixtures/verdict-ev2-eval.json", env!("CARGO_MANIFEST_DIR"));
    let set = load_set(&std::fs::read(&file).unwrap()).unwrap();
    let asks = plan(&set, &V2);
    let n = asks.len();
    // One plain run (n calls), then a run of two passes (2n calls) whose second pass answers the
    // first planned call wrong.
    let cases = set.cases.clone();
    let order: Vec<usize> = asks.iter().map(|a| a.position).collect();
    let (port, server) = serve(3 * n, move |k| {
        let (run, k) = if k < n { (0, k) } else { (1, k - n) };
        answer_text(&cases[order[k % n]], run == 1 && k == n)
    });
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let models = loopback_models(dir.path(), port);
    let command = |out: &std::path::Path, extra: &str| -> Vec<String> {
        format!(
            "report --fixtures {file} --models {} --profile local-candidate --versions 2 --out {} --approved-window {extra}",
            models.display(),
            out.display()
        )
        .split_whitespace()
        .map(String::from)
        .collect()
    };
    let read = |path: &std::path::Path| spud_proto::strict::parse(&std::fs::read(path).unwrap(), &Default::default()).unwrap();
    let plain_out = dir.path().join("plain.json");
    let plain = cli::main(&command(&plain_out, "")).unwrap();
    assert!(!plain.contains("repeat"), "{plain}");
    assert!(plain.lines().last().unwrap().starts_with(&format!("calls={n} seconds=")), "{plain}");
    let plain_file = read(&plain_out);
    assert!(plain_file.get("repeat").is_none());

    let out = dir.path().join("repeat.json");
    let text = cli::main(&command(&out, "--repeat 2")).unwrap();
    server.join().unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[lines.len() - 2], format!("repeat 2: passes complete 2 of 2; answers differed on 1 of {n}; passed every time {} of {n}", n - 1));
    assert!(lines[lines.len() - 1].starts_with(&format!("calls={} seconds=", 2 * n)), "{text}");
    // The report is the first pass, as the plain run's: all right.
    let plain_text: Vec<&str> = plain.lines().collect();
    assert_eq!(lines[..lines.len() - 2], plain_text[..plain_text.len() - 1]);
    let value = read(&out);
    assert_eq!(value.get("report"), plain_file.get("report"));
    assert_eq!(value.get("stopped"), Some(&Value::Null));
    let repeat = value.get("repeat").unwrap();
    assert_eq!(repeat.get("times").and_then(Value::as_u64), Some(2));
    assert_eq!(repeat.get("passes_complete").and_then(Value::as_u64), Some(2));
    assert_eq!(repeat.get("differed").and_then(Value::as_u64), Some(1));
    let first = &repeat.get("lines").and_then(Value::as_array).unwrap()[0];
    assert_eq!(first.get("passed").and_then(Value::as_u64), Some(1));
    assert_eq!(first.get("same"), Some(&Value::Bool(false)));
}
