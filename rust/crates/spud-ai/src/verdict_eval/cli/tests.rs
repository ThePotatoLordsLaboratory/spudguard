//! Tests of the `report` loop: giving way (`--not-after`, `--stop-file`, `--stop-when-slow`) and
//! the thinking experiment (`--experiment-thinking`).

use super::*;
use crate::qualify::plan;
use crate::verdict::VerdictScope;
use crate::verdict_eval::EvalCase;
use spud_proto::types::verdict::Disposition;
use std::cell::RefCell;

const EV2_FILE: &str = "tests/fixtures/verdict-ev2-eval.json";
const V1_FILE: &str = "tests/fixtures/verdict-v2-eval.json";
const V2: [ContractVersion; 1] = [ContractVersion::V2];

fn set_of(file: &str) -> EvalSet {
    super::super::load_set(&std::fs::read(file).unwrap()).unwrap()
}

fn profile() -> crate::profiles::Profile {
    crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1)
}

/// The model's text for `case` in `version`: its expected answer, or (with `wrong`) another
/// disposition with no proposal.
fn answer_json(case: &EvalCase, version: ContractVersion, wrong: bool) -> serde_json::Value {
    let disposition = match (wrong, case.disposition) {
        (false, d) => d,
        (true, Disposition::NeedsReview) => Disposition::ExpectedActivity,
        (true, _) => Disposition::NeedsReview,
    };
    let mut reply = serde_json::json!({
        "type": "verdict",
        "disposition": crate::verdict::disposition_str(disposition), "confidence": "high",
        "abstain": disposition == Disposition::InsufficientEvidence,
        "primary_evidence": [case.seed], "context_evidence": [], "uncertainty": [], "summary": "As shown.",
        "execution": "none",
    });
    if version == ContractVersion::V2 {
        reply["contract_version"] = 2.into();
        reply["rule_assessment"] = case.rule_assessment.code().into();
        reply["proposed_action"] = (if wrong { "none" } else { case.proposals[0].code() }).into();
    }
    reply
}

fn answer(case: &EvalCase, version: ContractVersion, scope: &VerdictScope, wrong: bool) -> AiResult<crate::verdict_v2::AnyVerdict> {
    let reply = Value::try_from(answer_json(case, version, wrong)).unwrap();
    crate::verdict_v2::validate_model_verdict_for(version, &reply, scope)
}

/// What a call `k` (counted from 0 over every pass) gets.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reply {
    Right,
    Wrong,
    Fail(&'static str),
}

/// A caller over the plan of `set` in `versions`: call `k` is the plan's ask `k mod n`, and gets
/// `script(k)`. It records the asks it was called for.
#[allow(clippy::type_complexity)]
fn caller<'a>(
    set: &'a EvalSet,
    versions: &'a [ContractVersion],
    script: impl Fn(usize) -> Reply + 'a,
    seen: &'a RefCell<Vec<Ask>>,
) -> impl FnMut(&[u8], &VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict> + 'a {
    let asks = plan(set, versions);
    move |_request, scope| {
        let k = seen.borrow().len();
        let ask = asks[k % asks.len()];
        seen.borrow_mut().push(ask);
        let case = &set.cases[ask.position];
        assert_eq!(scope.seed_id, case.seed, "the request is the planned case's");
        match script(k) {
            Reply::Right => answer(case, ask.version, scope, false),
            Reply::Wrong => answer(case, ask.version, scope, true),
            Reply::Fail(code) => Err(AiError::rejected(code)),
        }
    }
}

/// The file and the text `report` gives for a run, built as `case_report` builds them.
fn report_bytes(set: &EvalSet, versions: &[ContractVersion], times: usize, first: &CaseRun, more: &[CaseRun]) -> String {
    let report = crate::qualify::report(&profile(), set, versions, &first.answers).unwrap();
    let summary = repeat_summary(set, versions, times, first, more).unwrap();
    let value = with_repeat(case_report_value(&report, set, versions, first), summary.as_ref());
    let text = summary.as_ref().map(|s| s.text_line()).unwrap_or_default();
    format!("{}\n{}{}", crate::util::canonical(&value), report.render_text(), text)
}

fn sha(text: &str) -> String {
    crate::util::sha256_hex(text.as_bytes())
}

/// The scenarios of the byte-for-byte check: (set file, versions, passes, script).
#[allow(clippy::type_complexity)]
fn scenarios() -> Vec<(&'static str, Vec<ContractVersion>, usize, Box<dyn Fn(usize) -> Reply>)> {
    vec![
        // One pass, both versions, a wrong answer and a transport failure kept as answers.
        (V1_FILE, vec![ContractVersion::V1, ContractVersion::V2], 1, Box::new(|k| match k {
            1 => Reply::Wrong,
            3 => Reply::Fail("inference_deadline"),
            5 => Reply::Fail("inference_transport_failed"),
            _ => Reply::Right,
        })),
        // Two passes of an evidence version 2 set, complete.
        (EV2_FILE, V2.to_vec(), 2, Box::new(|k| match k {
            2 => Reply::Fail("inference_backend_unavailable"),
            7 => Reply::Wrong,
            _ => Reply::Right,
        })),
        // Three passes, a busy reply in the second.
        (EV2_FILE, V2.to_vec(), 3, Box::new(|k| if k == 19 { Reply::Fail("inference_busy") } else { Reply::Right })),
    ]
}

/// Without the new options a report is what the code gave before them, byte for byte: the
/// digests were taken from the code as it was before `--not-after`, `--stop-file` and
/// `--stop-when-slow` were added, through `ask_cases_repeated` and `run_experiment_repeated`,
/// whose calls (a few microseconds each) all timed as 0.000 seconds; here the clock reads 0.
/// The two evidence version 2 digests were taken again after `9b0a5a75` named fitted
/// evidence version 2 sets `ev2-i<n>-…` (request layout 2): the `fixture_set` id is the only
/// byte of those reports that changed. That id changed once more when `_context` items left the
/// `primary_evidence` list of the answer schema (2026-12-10): the id of before stands in for it
/// here, so the digests stay and show that nothing else did.
#[test]
fn a_report_without_the_new_options_is_byte_for_byte_what_it_was() {
    const ID_BEFORE: &str = "ev2-i1-2e7f60b3ae9f0dadec6934371918f8c3d062d3b6e4f0e89d4374cd18282d766a";
    let id = crate::qualify::fixture_set_id(&set_of(EV2_FILE), &V2);
    assert_ne!(id, ID_BEFORE);
    let mut got = Vec::new();
    for (file, versions, times, script) in scenarios() {
        let set = set_of(file);
        let seen = RefCell::new(Vec::new());
        let give_way = GiveWay::default();
        let mut pace = Pace { gate: None, now: &|| 0.0, sleep: &|_| {}, clock: &|| 0.0, give_way: &give_way };
        let (first, more) = ask_cases_paced(&set, &versions, &profile().guard(), times, &mut pace, caller(&set, &versions, script, &seen)).unwrap();
        let text = report_bytes(&set, &versions, times, &first, &more);
        assert_eq!(text.contains(&id), file == EV2_FILE);
        got.push(sha(&text.replace(&id, ID_BEFORE)));
    }
    // An instruction experiment of two passes.
    let set = set_of(EV2_FILE);
    let instruction = super::super::experiment::Instruction::parse(b"Decide with care.").unwrap();
    let guard = profile().guard();
    let seen = RefCell::new(Vec::new());
    let script = |k: usize| if k == 4 { Reply::Wrong } else { Reply::Right };
    let give_way = GiveWay::default();
    let mut pace = Pace { gate: None, now: &|| 0.0, sleep: &|_| {}, clock: &|| 0.0, give_way: &give_way };
    let (experiment, more) =
        run_experiment_paced(&set, &instruction, &guard, 2, &mut pace, caller(&set, &V2, script, &seen)).unwrap();
    let mut report = crate::qualify::report(&profile(), &set, &V2, &experiment.run.answers).unwrap();
    report.fixture_set = super::super::experiment::experiment_set_id(&set, &V2, &instruction);
    let summary = repeat_summary(&set, &V2, 2, &experiment.run, &more).unwrap();
    let value = with_repeat(experiment_report_value(&report, &set, &experiment, &instruction), summary.as_ref());
    let text = format!("{}\n{}\n{}", crate::util::canonical(&value), super::super::experiment::header_line(&instruction), report.render_text());
    got.push(sha(&text));
    assert_eq!(
        got,
        [
            "c105e06baab4d1f841dc80c95e2882e346bef15a16ce5a2b717f9017cf033787",
            "962b158b79d679def7a991490c0e2f21888746effae9115e581113353db043b3",
            "6aca91f4e6efe86cea425a6cb8bf907310c89b4e5c7956d53f49d90c53ae7470",
            "47abc1295ede1c86ea6977ace5dbc1e5c0cded9f4c88e841c6a853784fc2f37e",
        ]
    );
}

/// A run of the evidence version 2 set in `passes` passes (an instruction experiment with
/// `experiment`) that gives way as `give_way` says. Call `k` (from 0, over every pass) gets
/// `script(k)` and takes `took(k)` seconds on the call clock; `before(k)` runs as call `k` is
/// made (to make a stop file). `now` reads the number of calls made so far, in seconds.
#[allow(clippy::type_complexity)]
fn paced_run(
    give_way: &GiveWay,
    passes: usize,
    experiment: bool,
    script: impl Fn(usize) -> Reply,
    took: impl Fn(usize) -> f64,
    before: impl Fn(usize),
) -> (CaseRun, Vec<CaseRun>, Vec<Ask>) {
    let set = set_of(EV2_FILE);
    let seen = RefCell::new(Vec::new());
    let clock = std::cell::Cell::new(0.0);
    let now = || seen.borrow().len() as f64;
    let read_clock = || clock.get();
    let mut pace = Pace { gate: None, now: &now, sleep: &|_| {}, clock: &read_clock, give_way };
    let mut inner = caller(&set, &V2, &script, &seen);
    let call = |request: &[u8], scope: &VerdictScope| {
        let k = seen.borrow().len();
        before(k);
        clock.set(clock.get() + took(k));
        inner(request, scope)
    };
    let (first, more) = if experiment {
        let instruction = super::super::experiment::Instruction::parse(b"Decide with care.").unwrap();
        let (run, more) = run_experiment_paced(&set, &instruction, &profile().guard(), passes, &mut pace, call).unwrap();
        (run.run, more)
    } else {
        ask_cases_paced(&set, &V2, &profile().guard(), passes, &mut pace, call).unwrap()
    };
    let asked = seen.borrow().clone();
    (first, more, asked)
}

/// The three ways to give way, each set to stop the run as call `at` (from 0, over every pass)
/// is reached or made, with the code it stops with and whether call `at` is made and kept.
fn stops(at: usize, dir: &std::path::Path) -> Vec<(GiveWay, Reply, f64, &'static str, usize, usize)> {
    let file = dir.join(format!("stop-{at}"));
    vec![
        // The moment comes after `at` calls: no call `at`.
        (GiveWay { not_after: Some(at as u64), ..GiveWay::default() }, Reply::Right, 1.0, WINDOW_CLOSED, at, at),
        // The stop file appears during call `at - 1`: no call `at`.
        (GiveWay { stop_file: Some(file), ..GiveWay::default() }, Reply::Right, 1.0, STOP_REQUESTED, at, at),
        // Call `at` takes 11 seconds of a 10-second limit: made, kept.
        (GiveWay { stop_when_slow: Some(10), ..GiveWay::default() }, Reply::Right, 11.0, SLOW_CALL, at + 1, at + 1),
        // Call `at` is answered wrong and slowly: kept as it is.
        (GiveWay { stop_when_slow: Some(10), ..GiveWay::default() }, Reply::Wrong, 10.5, SLOW_CALL, at + 1, at + 1),
        // Call `at` gets no answer: made, not kept, its code stops the run.
        (GiveWay { stop_when_slow: Some(600), ..GiveWay::default() }, Reply::Fail("inference_deadline"), 1.0, "inference_deadline", at + 1, at),
        (GiveWay { stop_when_slow: Some(600), ..GiveWay::default() }, Reply::Fail("inference_transport_failed"), 1.0, "inference_transport_failed", at + 1, at),
        (GiveWay { stop_when_slow: Some(600), ..GiveWay::default() }, Reply::Fail("inference_backend_unavailable"), 1.0, "inference_backend_unavailable", at + 1, at),
        (GiveWay { stop_when_slow: Some(600), ..GiveWay::default() }, Reply::Fail("inference_connect_failed"), 1.0, "inference_connect_failed", at + 1, at),
    ]
}

fn tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// Each option stops a single pass, a later pass of `--repeat`, and an experiment at the right
/// call: no call after it, the calls not made open, the stop code kept.
#[test]
fn each_option_stops_the_run_at_the_right_call_in_any_pass_and_in_an_experiment() {
    let set = set_of(EV2_FILE);
    let asks = plan(&set, &V2);
    let n = asks.len();
    assert!(n > 6);
    let dir = tempdir();
    for experiment in [false, true] {
        // A stop in the first pass (call 3), and in the second pass of three (call n + 2).
        for (passes, at) in [(1, 3), (3, n + 2)] {
            for (give_way, reply, slow, code, made, kept) in stops(at, dir.path()) {
                let file = give_way.stop_file.clone();
                let (first, more, asked) = paced_run(
                    &give_way,
                    passes,
                    experiment,
                    |k| if k == at { reply } else { Reply::Right },
                    |k| if k == at { slow } else { 1.0 },
                    |k| {
                        if let Some(path) = &file
                            && k + 1 == at
                        {
                            std::fs::write(path, b"").unwrap();
                        }
                    },
                );
                let label = format!("{give_way:?} {reply:?} experiment={experiment} at={at}");
                assert_eq!(asked.len(), made, "{label}");
                // The pass that stopped holds the code; the passes before it are whole; none after.
                let pass = at / n;
                let runs: Vec<&CaseRun> = std::iter::once(&first).chain(&more).collect();
                assert_eq!(runs.len(), pass + 1, "{label}");
                assert!(runs[..pass].iter().all(|r| r.stopped.is_none() && r.answers.len() == n), "{label}");
                let stopped = runs[pass];
                assert_eq!(stopped.stopped, Some(code), "{label}");
                assert_eq!(stopped.answers.len(), kept - pass * n, "{label}");
                assert_eq!(stopped.seconds.len(), made - pass * n, "{label}");
                let at_ask = asks[at % n];
                if kept == made {
                    if made > at {
                        // The slow call's answer is the one it gave, its time the one it took.
                        let expected = if reply == Reply::Wrong { answer_got(&set, at_ask, true) } else { answer_got(&set, at_ask, false) };
                        assert_eq!(stopped.answers.get(&at_ask), Some(&expected), "{label}");
                        assert_eq!(stopped.seconds.get(&at_ask), Some(&slow), "{label}");
                    }
                } else {
                    assert!(!stopped.answers.contains_key(&at_ask), "{label}");
                }
                assert!(asks[(at % n) + 1..].iter().all(|a| !stopped.answers.contains_key(a) && !stopped.seconds.contains_key(a)), "{label}");
                // The summary of a repeated run says how far it got.
                if passes > 1 {
                    let summary = repeat_summary(&set, &V2, passes, &first, &more).unwrap().unwrap();
                    assert_eq!(summary.passes_complete, pass, "{label}");
                }
                if let Some(path) = &file {
                    std::fs::remove_file(path).unwrap();
                }
            }
        }
    }
}

/// The answer a call to `ask` gets from [`answer`].
fn answer_got(set: &EvalSet, ask: Ask, wrong: bool) -> Got {
    let case = &set.cases[ask.position];
    Got::from_result(&answer(case, ask.version, &case.scope().unwrap(), wrong))
}

/// Without `--stop-when-slow` a call with no answer is that case's answer and the run goes on,
/// as it always did, also when the other two options are given; a slow call is kept and the run
/// goes on.
#[test]
fn without_stop_when_slow_a_failed_or_slow_call_is_kept_and_the_run_goes_on() {
    let set = set_of(EV2_FILE);
    let asks = plan(&set, &V2);
    let n = asks.len();
    let dir = tempdir();
    let others = GiveWay { not_after: Some(1_000_000), stop_file: Some(dir.path().join("absent")), stop_when_slow: None };
    for give_way in [GiveWay::default(), others] {
        for code in NO_ANSWER_CODES {
            let (first, more, asked) =
                paced_run(&give_way, 1, false, |k| if k == 2 { Reply::Fail(code) } else { Reply::Right }, |k| if k == 3 { 5000.0 } else { 1.0 }, |_| {});
            assert_eq!((asked.len(), more.len(), first.stopped), (n, 0, None), "{code}");
            assert_eq!(first.answers.len(), n);
            assert_eq!(first.answers.get(&asks[2]), Some(&Got::Refused(code.to_owned())));
            assert_eq!(first.seconds.get(&asks[3]), Some(&5000.0));
        }
    }
    // With the limit, a call exactly at it is not slow.
    let limit = GiveWay { stop_when_slow: Some(10), ..GiveWay::default() };
    let (first, _, asked) = paced_run(&limit, 1, false, |_| Reply::Right, |k| if k == 1 { 10.0 } else { 1.0 }, |_| {});
    assert_eq!((asked.len(), first.stopped), (n, None));
    // A reply that came but cannot be used is an answer: kept, and the run goes on.
    for code in ["inference_generation_incomplete", "inference_response_invalid", "inference_response_budget", "invalid_json"] {
        let (first, _, asked) = paced_run(&limit, 1, false, |k| if k == 1 { Reply::Fail(code) } else { Reply::Right }, |_| 1.0, |_| {});
        assert_eq!((asked.len(), first.stopped), (n, None), "{code}");
        assert_eq!(first.answers.get(&asks[1]), Some(&Got::Refused(code.to_owned())));
    }
    // A busy reply stops the run as it always did.
    let (first, _, asked) = paced_run(&limit, 1, false, |k| if k == 1 { Reply::Fail("inference_busy") } else { Reply::Right }, |_| 1.0, |_| {});
    assert_eq!((asked.len(), first.stopped, first.answers.len()), (2, Some("inference_busy"), 1));
}

/// `--not-after` in the past, or a stop file already there: no call at all, not even the
/// permit's look; every call open.
#[test]
fn a_moment_already_past_or_a_stop_file_already_there_makes_no_call() {
    let dir = tempdir();
    let there = dir.path().join("stop");
    std::fs::create_dir(&there).unwrap();
    let dangling = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path().join("absent"), &dangling).unwrap();
    for (give_way, code) in [
        (GiveWay { not_after: Some(0), ..GiveWay::default() }, WINDOW_CLOSED),
        (GiveWay { stop_file: Some(there), ..GiveWay::default() }, STOP_REQUESTED),
        (GiveWay { stop_file: Some(dangling), ..GiveWay::default() }, STOP_REQUESTED),
    ] {
        let set = set_of(EV2_FILE);
        // The permit's file is not there: a look at it would stop the run with its own code.
        let mut gate = permit::PermitGate::new(
            permit::PermitSettings { path: dir.path().join("absent-permit"), max_age_seconds: 180, quiet_seconds: 180 },
            180,
        );
        let mut pace = Pace { gate: Some(&mut gate), now: &|| 100.0, sleep: &|_| panic!("no wait"), clock: &|| 0.0, give_way: &give_way };
        let (first, more) = ask_cases_paced(&set, &V2, &profile().guard(), 3, &mut pace, |_, _| panic!("no call")).unwrap();
        assert_eq!((first.stopped, first.answers.len(), first.seconds.len(), more.len()), (Some(code), 0, 0, 0));
        assert_eq!(gate.stopped(), None, "the permit was not looked at");
    }
}

/// After the permit's spacing is waited out, the way is looked at again before the call.
#[test]
fn the_way_is_looked_at_again_after_the_permit_spacing() {
    let dir = tempdir();
    let permit_path = dir.path().join("permit.json");
    // The test clock starts at the real time (the permit's age is read from its file) and moves
    // only when the gate waits.
    let start = permit::real_now();
    let quiet_since = start as i64 - 1000;
    std::fs::write(&permit_path, format!(r#"{{"quiet_since":{quiet_since},"schema":"spudguard.model-permit.v1","state":"quiet"}}"#)).unwrap();
    let waited = std::cell::Cell::new(0.0);
    let now = || start + waited.get();
    let sleep = |s: f64| waited.set(waited.get() + s);
    // The moment comes 100 seconds in: after the first call, before the second (180 apart).
    let give_way = GiveWay { not_after: Some(start as u64 + 100), ..GiveWay::default() };
    let settings = permit::PermitSettings { path: permit_path, max_age_seconds: 3600, quiet_seconds: 180 };
    let mut gate = permit::PermitGate::new(settings, 180);
    let set = set_of(EV2_FILE);
    let seen = RefCell::new(Vec::new());
    let mut pace = Pace { gate: Some(&mut gate), now: &now, sleep: &sleep, clock: &|| 0.0, give_way: &give_way };
    let (first, _) = ask_cases_paced(&set, &V2, &profile().guard(), 1, &mut pace, caller(&set, &V2, |_| Reply::Right, &seen)).unwrap();
    assert_eq!((seen.borrow().len(), first.stopped), (1, Some(WINDOW_CLOSED)));
    assert!(waited.get() >= 180.0, "the gate waited out the spacing first");
}

#[test]
fn only_report_takes_the_ways_to_give_way_once_each_and_in_range() {
    let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    let base = "report --fixtures f --models m --profile p --out o --approved-window --versions 2";
    // Without them the command is what it was.
    assert!(matches!(parse_args(&args(base)).unwrap(), Command::Report { .. }));
    let parsed = parse_args(&args(&format!("{base} --not-after 1700000000 --stop-file /x/stop --stop-when-slow 90 --repeat 2"))).unwrap();
    let Command::ReportWith { report, options } = parsed else { panic!("{parsed:?}") };
    assert!(matches!(*report, Command::Report { repeat: 2, .. }));
    assert_eq!(
        options.give_way,
        GiveWay { not_after: Some(1_700_000_000), stop_file: Some("/x/stop".into()), stop_when_slow: Some(90) }
    );
    for one in ["--not-after 0", "--stop-file s", "--stop-when-slow 1", "--stop-when-slow 3600"] {
        let parsed = parse_args(&args(&format!("{base} {one}"))).unwrap();
        assert!(matches!(&parsed, Command::ReportWith { report, .. } if matches!(**report, Command::Report { .. })), "{one}");
        let parsed = parse_args(&args(&format!("{base} {one} --experiment-instruction i"))).unwrap();
        assert!(matches!(&parsed, Command::ReportWith { report, .. } if matches!(**report, Command::ReportExperiment { .. })), "{one}");
        for verb in [
            "run --fixtures f --models m --profile p --out o --approved-window",
            "check --fixtures f",
            "training-export --fixtures f --out o",
            "generate-training --count 1 --seed 1 --out-set s --out-jsonl j",
        ] {
            assert_eq!(parse_args(&args(&format!("{verb} {one}"))).unwrap_err().code(), "usage", "{verb} {one}");
        }
    }
    for bad in [
        "--not-after 1 --not-after 2",
        "--stop-file a --stop-file b",
        "--stop-when-slow 5 --stop-when-slow 6",
        "--not-after",
        "--stop-file",
        "--stop-when-slow",
        "--not-after -1",
        "--not-after 1.5",
        "--not-after soon",
        "--not-after 18446744073709551616",
        "--stop-when-slow 0",
        "--stop-when-slow 3601",
        "--stop-when-slow 1.5",
        "--stop-when-slow -5",
    ] {
        assert_eq!(parse_args(&args(&format!("{base} {bad}"))).unwrap_err().code(), "usage", "{bad}");
    }
    // The window rule still comes first.
    let unapproved = "report --fixtures f --models m --profile p --out o --versions 2 --not-after 1";
    assert_eq!(parse_args(&args(unapproved)).unwrap_err().code(), "evaluation_window_not_approved");
}

/// What a fake model server on loopback does with one call.
#[derive(Clone, Debug)]
enum Serve {
    /// Answer with this model text.
    Text(String),
    /// Make this file, then answer with this model text.
    StopThen(std::path::PathBuf, String),
    /// Close the connection without a reply.
    Drop,
}

/// A fake model server on loopback that serves `plan` in order. Gives the port and the thread.
fn serve(plan: Vec<Serve>) -> (u16, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for step in plan {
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
            let text = match step {
                Serve::Drop => continue,
                Serve::Text(text) => text,
                Serve::StopThen(path, text) => {
                    std::fs::write(path, b"").unwrap();
                    text
                }
            };
            let completion = serde_json::json!({"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]}).to_string();
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{completion}", completion.len()).unwrap();
        }
    });
    (port, server)
}

/// `report` through the command line against a loopback model.
fn report_command(models: &std::path::Path, out: &std::path::Path, extra: &str) -> Vec<String> {
    format!(
        "report --fixtures {EV2_FILE} --models {} --profile local-candidate --versions 2 --out {} --approved-window {extra}",
        models.display(),
        out.display()
    )
    .split_whitespace()
    .map(String::from)
    .collect()
}

fn read_report(path: &std::path::Path) -> Value {
    spud_proto::strict::parse(&std::fs::read(path).unwrap(), &Default::default()).unwrap()
}

/// The texts of the right answers to the plan, in order.
fn right_texts(set: &EvalSet) -> Vec<String> {
    plan(set, &V2).iter().map(|a| answer_json(&set.cases[a.position], ContractVersion::V2, false).to_string()).collect()
}

/// A stopped run writes its report: re-readable, with the calls not made open, `stopped` set
/// (also for a stop in a later pass), the repeat member saying how far it got, and the command
/// ending with the code.
#[test]
fn a_stopped_report_is_written_and_says_where_it_stopped() {
    let set = set_of(EV2_FILE);
    let n = plan(&set, &V2).len();
    let texts = right_texts(&set);
    let dir = tempdir();
    let stop = dir.path().join("stop");
    // `--stop-file` with `--repeat 2`: the file appears during call n + 1 (the second of pass 2).
    let mut steps: Vec<Serve> = texts.iter().cloned().map(Serve::Text).collect();
    steps.push(Serve::Text(texts[0].clone()));
    steps.push(Serve::StopThen(stop.clone(), texts[1].clone()));
    let (port, server) = serve(steps);
    let models = crate::verdict_eval::repeat::tests::loopback_models(dir.path(), port);
    let out = dir.path().join("stopped.json");
    let error = main(&report_command(&models, &out, &format!("--repeat 2 --stop-file {}", stop.display()))).unwrap_err();
    server.join().unwrap();
    assert_eq!(error.code(), STOP_REQUESTED);
    let file = read_report(&out);
    assert_eq!(file.get("stopped").and_then(Value::as_str), Some(STOP_REQUESTED));
    let repeat = file.get("repeat").unwrap();
    assert_eq!(repeat.get("passes_complete").and_then(Value::as_u64), Some(1));
    let asked: Vec<u64> = repeat.get("lines").and_then(Value::as_array).unwrap().iter().map(|l| l.get("asked").and_then(Value::as_u64).unwrap()).collect();
    assert_eq!(asked[..3], [2, 2, 1]);
    // The report is the whole first pass, every answer right.
    let totals = file.get("report").and_then(|r| r.get("totals")).unwrap();
    assert_eq!(totals.get("answered").and_then(Value::as_u64), Some(n as u64));
    assert_eq!(totals.get("passed").and_then(Value::as_u64), Some(n as u64));

    // `--not-after` in the past: no connection at all; every call open; the file says so.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let models = crate::verdict_eval::repeat::tests::loopback_models(dir.path(), listener.local_addr().unwrap().port());
    let out = dir.path().join("closed.json");
    let error = main(&report_command(&models, &out, "--not-after 1")).unwrap_err();
    assert_eq!(error.code(), WINDOW_CLOSED);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock, "no call was made");
    let file = read_report(&out);
    assert_eq!(file.get("stopped").and_then(Value::as_str), Some(WINDOW_CLOSED));
    assert!(file.get("call_seconds").and_then(Value::as_array).unwrap().iter().all(Value::is_null));
    let totals = file.get("report").and_then(|r| r.get("totals")).unwrap();
    assert_eq!(totals.get("answered").and_then(Value::as_u64), Some(0));
    assert_eq!(totals.get("not_answered").and_then(Value::as_u64), Some(n as u64));
    assert!(file.get("repeat").is_none());
}

/// A dropped connection: without `--stop-when-slow` it is that case's answer and the run goes
/// on; with it the run stops, the call stays open, and the command ends with the code.
#[test]
fn a_call_with_no_answer_stops_the_run_only_under_stop_when_slow() {
    let set = set_of(EV2_FILE);
    let n = plan(&set, &V2).len();
    let texts = right_texts(&set);
    let dir = tempdir();
    for slow in [false, true] {
        let mut steps: Vec<Serve> = texts.iter().cloned().map(Serve::Text).collect();
        steps[1] = Serve::Drop;
        if slow {
            steps.truncate(2);
        }
        let (port, server) = serve(steps);
        let models = crate::verdict_eval::repeat::tests::loopback_models(dir.path(), port);
        let out = dir.path().join(format!("dropped-{slow}.json"));
        let result = main(&report_command(&models, &out, if slow { "--stop-when-slow 600" } else { "" }));
        server.join().unwrap();
        let file = read_report(&out);
        let lines = file.get("report").and_then(|r| r.get("lines")).and_then(Value::as_array).unwrap();
        let seconds = file.get("call_seconds").and_then(Value::as_array).unwrap();
        let totals = file.get("report").and_then(|r| r.get("totals")).unwrap();
        if slow {
            let code = result.unwrap_err().code();
            assert!(NO_ANSWER_CODES.contains(&code), "{code}");
            assert_eq!(file.get("stopped").and_then(Value::as_str), Some(code));
            assert_eq!(totals.get("answered").and_then(Value::as_u64), Some(1));
            assert!(lines[1].get("got").is_some_and(|g| *g == Value::Null), "{:?}", lines[1]);
            assert!(seconds[1].as_f64().is_some() && seconds[2..].iter().all(Value::is_null));
        } else {
            let text = result.unwrap();
            assert!(text.lines().last().unwrap().starts_with(&format!("calls={n} seconds=")), "{text}");
            assert_eq!(file.get("stopped"), Some(&Value::Null));
            assert_eq!(totals.get("answered").and_then(Value::as_u64), Some(n as u64));
            let got = lines[1].get("got").and_then(Value::as_str).unwrap();
            assert!(got.starts_with("refused:inference_"), "{got}");
        }
    }
}

// ---- The thinking experiment (`--experiment-thinking TOKENS`).

use super::super::experiment::{
    EXPERIMENT_SET_PREFIX, Instruction, MAX_THINKING_TOKENS, MIN_THINKING_TOKENS, experiment_set_id, experiment_set_id_with,
    header_line, header_line_with, report_member, report_member_with, thinking_guard,
};

fn http_profile(context_tokens: u32) -> crate::profiles::Profile {
    let mut profile = profile();
    profile.transport = crate::profiles::Transport::Http;
    profile.endpoint = Some("http://127.0.0.1:9/v1".into());
    profile.context_tokens = context_tokens;
    profile
}

#[test]
fn only_report_in_verdict_version_2_takes_a_thinking_budget() {
    let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    let base = "report --fixtures f --models m --profile p --out o --approved-window";
    for tokens in [MIN_THINKING_TOKENS, 1024, MAX_THINKING_TOKENS] {
        let parsed = parse_args(&args(&format!("{base} --versions 2 --experiment-thinking {tokens}"))).unwrap();
        let Command::ReportWith { report, options } = parsed else { panic!("{parsed:?}") };
        assert!(matches!(*report, Command::Report { ref versions, repeat: 1, .. } if *versions == V2));
        assert_eq!(options, ReportOptions { give_way: GiveWay::default(), thinking_tokens: Some(tokens), instruction: crate::evidence_v2::InstructionVersion::V1 });
    }
    // With an instruction file, a repeat count and the ways to give way.
    let all = format!("{base} --versions 2 --experiment-thinking 512 --experiment-instruction i --repeat 3 --not-after 9 --stop-when-slow 60");
    let Command::ReportWith { report, options } = parse_args(&args(&all)).unwrap() else { panic!() };
    assert!(matches!(*report, Command::ReportExperiment { repeat: 3, .. }));
    assert_eq!(options.thinking_tokens, Some(512));
    assert_eq!(options.give_way.stop_when_slow, Some(60));
    for versions in ["1", "both"] {
        let refused = parse_args(&args(&format!("{base} --versions {versions} --experiment-thinking 256"))).unwrap_err();
        assert_eq!(refused.code(), "experiment_needs_verdict_v2");
    }
    for bad in ["63", "8193", "0", "-64", "1e3", "lots", "256 --experiment-thinking 256"] {
        let line = format!("{base} --versions 2 --experiment-thinking {bad}");
        assert_eq!(parse_args(&args(&line)).unwrap_err().code(), "usage", "{bad}");
    }
    assert_eq!(parse_args(&args(&format!("{base} --versions 2 --experiment-thinking"))).unwrap_err().code(), "usage");
    for verb in [
        "run --fixtures f --models m --profile p --out o --approved-window",
        "check --fixtures f",
        "training-export --fixtures f --out o",
        "generate-training --count 1 --seed 1 --out-set s --out-jsonl j",
    ] {
        assert_eq!(parse_args(&args(&format!("{verb} --experiment-thinking 256"))).unwrap_err().code(), "usage", "{verb}");
    }
}

/// The room for a document is the context less `output_tokens + TOKENS` less the reserve; only
/// an HTTP profile, and only with at least 128 prompt tokens left.
#[test]
fn a_thinking_guard_leaves_room_for_the_thinking_and_refuses_what_cannot_take_it() {
    let profile = http_profile(32768);
    let guard = thinking_guard(&profile, 1024).unwrap();
    assert_eq!(guard.budget().max_completion_tokens, 640 + 1024);
    assert_eq!(guard.prompt_tokens_available(), 32768 - 640 - 1024 - 128);
    assert_eq!(guard.budget().context_tokens, profile.budget().context_tokens);
    // The profile itself is not changed: its own budget is the one the manager uses.
    assert_eq!(profile.budget().max_completion_tokens, 640);
    // The SSH gate builds its own request on the far side.
    let mut gated = http_profile(32768);
    gated.transport = crate::profiles::Transport::SshGate;
    assert_eq!(thinking_guard(&gated, 256).unwrap_err().code(), "experiment_thinking_needs_http");
    // 128 prompt tokens left is enough; 127 is not.
    let edge = 640 + 8192 + 128 + 128;
    assert_eq!(thinking_guard(&http_profile(edge), 8192).unwrap().prompt_tokens_available(), 128);
    assert_eq!(thinking_guard(&http_profile(edge - 1), 8192).unwrap_err().code(), "experiment_thinking_over_context");
    assert_eq!(thinking_guard(&http_profile(4096), 8192).unwrap_err().code(), "experiment_thinking_over_context");
    for bad in [0, MIN_THINKING_TOKENS - 1, MAX_THINKING_TOKENS + 1] {
        assert_eq!(thinking_guard(&profile, bad).unwrap_err().code(), "usage");
    }
}

/// The request is `review_payload`'s for the same messages with exactly three changes:
/// `max_tokens` raised by the budget, `enable_thinking` true, and `reasoning_budget_tokens` added
/// at the end.
#[test]
fn a_thinking_request_is_the_plain_one_with_thinking_on_and_room_for_it() {
    use crate::inference::gate_request::{review_payload, thinking_payload};
    let vectors: serde_json::Value = serde_json::from_slice(include_bytes!("../../../tests/vectors/gate_review_vectors.json")).unwrap();
    let mut checked = 0;
    for sample in vectors["samples"].as_array().unwrap().iter().filter(|s| s.get("body").is_some()) {
        let request = sample["request"].as_str().unwrap();
        let messages = crate::evidence_v2::review_messages_for(request, sample["seed_id"].as_str().unwrap()).unwrap();
        let version = crate::verdict_v2::request_version(request.as_bytes());
        for constrained in [true, false] {
            for tokens in [MIN_THINKING_TOKENS, 1000, MAX_THINKING_TOKENS] {
                let plain = review_payload("m", &messages, 640, version, constrained).unwrap().to_json();
                let thinking = thinking_payload("m", &messages, 640, tokens, version, constrained).unwrap().to_json();
                let expected = plain
                    .replacen("\"max_tokens\":640,", &format!("\"max_tokens\":{},", 640 + tokens), 1)
                    .replacen(
                        "\"chat_template_kwargs\":{\"enable_thinking\":false}}",
                        &format!("\"chat_template_kwargs\":{{\"enable_thinking\":true}},\"reasoning_budget_tokens\":{tokens}}}"),
                        1,
                    );
                assert_ne!(expected, plain);
                assert_eq!(thinking, expected);
                assert!(plain.ends_with("\"chat_template_kwargs\":{\"enable_thinking\":false}}"));
                checked += 1;
            }
        }
    }
    assert!(checked >= 12);
}

/// An experiment's set id never has a qualification's form, and differs between two budgets,
/// between thinking on and off, and between the built-in text and a file. The member and the
/// first line name the budget and the source; an instruction experiment's are what they were.
#[test]
fn a_thinking_experiment_names_its_budget_and_is_never_a_qualification() {
    let set = set_of(EV2_FILE);
    let built_in = Instruction::built_in();
    let file = Instruction::parse(b"Decide with care.").unwrap();
    let same_text = Instruction::parse(crate::evidence_v2::REVIEW_INSTRUCTION_EV2.as_bytes()).unwrap();
    let ids = [
        experiment_set_id_with(&set, &V2, &built_in, Some(256)),
        experiment_set_id_with(&set, &V2, &built_in, Some(512)),
        experiment_set_id_with(&set, &V2, &file, Some(256)),
        experiment_set_id_with(&set, &V2, &file, None),
        experiment_set_id_with(&set, &V2, &built_in, None),
        crate::qualify::fixture_set_id(&set, &V2),
    ];
    for (i, a) in ids.iter().enumerate() {
        for b in &ids[i + 1..] {
            assert_ne!(a, b);
        }
    }
    for id in &ids[..5] {
        assert!(id.starts_with(EXPERIMENT_SET_PREFIX), "{id}");
        assert_eq!(crate::qualify::set_evidence_version(id), None, "{id}");
    }
    // Without thinking, the id of an instruction experiment is what it was.
    assert_eq!(ids[3], experiment_set_id(&set, &V2, &file));
    // The same text from a file asks the same requests: the same id.
    assert_eq!(experiment_set_id_with(&set, &V2, &same_text, Some(256)), ids[0]);

    let member = report_member_with(&built_in, 1, 2, Some(256));
    let text = crate::evidence_v2::REVIEW_INSTRUCTION_EV2;
    assert_eq!(member.get("thinking_tokens").and_then(Value::as_u64), Some(256));
    assert_eq!(member.get("instruction_source").and_then(Value::as_str), Some("built_in"));
    assert_eq!(member.get("instruction_sha256").and_then(Value::as_str), Some(crate::util::sha256_hex(text.as_bytes()).as_str()));
    assert_eq!(member.get("instruction_bytes").and_then(Value::as_u64), Some(text.len() as u64));
    assert_eq!(member.get("qualification"), Some(&Value::Bool(false)));
    assert_eq!(report_member_with(&file, 0, 0, Some(64)).get("instruction_source").and_then(Value::as_str), Some("file"));
    assert_eq!(report_member_with(&file, 1, 2, None), report_member(&file, 1, 2));
    assert!(report_member(&file, 1, 2).get("thinking_tokens").is_none());
    let line = header_line_with(&built_in, Some(256));
    assert!(line.starts_with("EXPERIMENT, NOT A QUALIFICATION: thinking_tokens=256 instruction=built_in instruction_sha256="), "{line}");
    assert_eq!(header_line_with(&file, None), header_line(&file));
}

/// Each document is fitted to the room the thinking leaves: shortened the normal way, or, when
/// it cannot fit, answered `refused:evidence_over_budget` with no call; the run goes on.
#[test]
fn a_thinking_experiment_fits_each_document_to_the_room_that_is_left() {
    let set = set_of(EV2_FILE);
    let asks = plan(&set, &V2);
    let n = asks.len();
    let instruction = Instruction::built_in();
    let profile = http_profile(4096);
    let (mut saw_shortened, mut saw_not_fitted) = (false, false);
    for tokens in (MIN_THINKING_TOKENS..=3136).step_by(64) {
        let guard = thinking_guard(&profile, tokens).unwrap();
        let (mut shortened, mut not_fitted) = (0, 0);
        for ask in &asks {
            match super::super::experiment::request(&set.cases[ask.position], &instruction, &guard) {
                Ok((_, _, changed)) => shortened += usize::from(changed),
                Err(e) => {
                    assert_eq!(e.code(), "evidence_over_budget");
                    not_fitted += 1;
                }
            }
        }
        let calls = RefCell::new(0usize);
        let give_way = GiveWay::default();
        let mut pace = Pace { gate: None, now: &|| 0.0, sleep: &|_| {}, clock: &|| 0.0, give_way: &give_way };
        let (run, _) = run_experiment_paced(&set, &instruction, &guard, 1, &mut pace, |_, scope| {
            *calls.borrow_mut() += 1;
            let case = set.cases.iter().find(|c| c.seed == scope.seed_id).unwrap();
            answer(case, ContractVersion::V2, scope, false)
        })
        .unwrap();
        assert_eq!((run.shortened, run.not_fitted), (shortened, not_fitted), "{tokens}");
        assert_eq!(*calls.borrow(), n - not_fitted, "{tokens}");
        assert_eq!(run.run.answers.len(), n, "{tokens}");
        let refused = run.run.answers.values().filter(|g| **g == Got::Refused("evidence_over_budget".into())).count();
        assert_eq!(refused, not_fitted, "{tokens}");
        saw_shortened |= shortened > 0 && not_fitted < n;
        saw_not_fitted |= not_fitted > 0;
    }
    assert!(saw_shortened && saw_not_fitted, "the scan must reach both");
}

/// A fake model server on loopback that answers each call with the completion `replies[k]` (a
/// whole response body) and gives back the body of every request.
fn recording(replies: Vec<String>) -> (u16, std::thread::JoinHandle<Vec<Vec<u8>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut bodies = Vec::new();
        for reply in replies {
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
            bodies.push(body);
            write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
        }
        bodies
    });
    (port, server)
}

/// A loopback model configuration with a context of 32,768 tokens.
fn roomy_models(dir: &std::path::Path, port: u16) -> std::path::PathBuf {
    let models = dir.join(format!("models-{port}.toml"));
    let text = std::fs::read_to_string(crate::verdict_eval::repeat::tests::loopback_models(dir, port)).unwrap();
    std::fs::write(&models, text.replace("context_tokens = 4096", "context_tokens = 32768")).unwrap();
    models
}

/// The whole command against a fake model on loopback that thinks: each request is the normal
/// report's with thinking on and room for it, the thoughts in `reasoning_content` are never
/// kept, an answer cut off by the token limit is that call's failure and the run goes on, and the
/// file and the text say it is an experiment with this budget.
#[test]
fn a_thinking_report_sends_the_normal_request_with_thinking_on_and_keeps_no_thoughts() {
    let set = set_of(EV2_FILE);
    let n = plan(&set, &V2).len();
    let texts = right_texts(&set);
    let dir = tempdir();
    let thinking_reply = |k: usize, text: &str| {
        let (finish, content) = if k == 2 { ("length", "") } else { ("stop", text) };
        serde_json::json!({"model": "m", "choices": [{"index": 0, "finish_reason": finish,
            "message": {"role": "assistant", "reasoning_content": "SECRET_THOUGHT about the case", "content": content}}]})
        .to_string()
    };
    let plain_reply =
        |text: &str| serde_json::json!({"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]}).to_string();
    let bodies = |replies: Vec<String>, extra: &str, name: &str| {
        let (port, server) = recording(replies);
        let models = roomy_models(dir.path(), port);
        let out = dir.path().join(name);
        let text = main(&report_command(&models, &out, extra)).unwrap();
        (server.join().unwrap(), text, read_report(&out), out)
    };
    let (plain, _, plain_file, _) = bodies(texts.iter().map(|t| plain_reply(t)).collect(), "", "plain.json");
    let replies: Vec<String> = texts.iter().enumerate().map(|(k, t)| thinking_reply(k, t)).collect();
    let (thought, text, file, out) = bodies(replies, "--experiment-thinking 1024", "thinking.json");
    assert_eq!(thought.len(), n);
    for (plain, thought) in plain.iter().zip(&thought) {
        let plain = String::from_utf8(plain.clone()).unwrap();
        let expected = plain.replacen("\"max_tokens\":640,", "\"max_tokens\":1664,", 1).replacen(
            "\"chat_template_kwargs\":{\"enable_thinking\":false}}",
            "\"chat_template_kwargs\":{\"enable_thinking\":true},\"reasoning_budget_tokens\":1024}",
            1,
        );
        assert_ne!(expected, plain);
        assert_eq!(String::from_utf8(thought.clone()).unwrap(), expected);
    }
    // The thoughts are nowhere: not in the file, not in the text.
    let written = std::fs::read_to_string(&out).unwrap();
    assert!(!written.contains("SECRET") && !text.contains("SECRET"));
    assert!(!written.contains("reasoning") && !text.contains("reasoning"));
    // The cut-off answer is that call's failure; every other call is answered right.
    let lines = file.get("report").and_then(|r| r.get("lines")).and_then(Value::as_array).unwrap();
    assert_eq!(lines[2].get("got").and_then(Value::as_str), Some("refused:inference_generation_incomplete"));
    let totals = file.get("report").and_then(|r| r.get("totals")).unwrap();
    assert_eq!(totals.get("answered").and_then(Value::as_u64), Some(n as u64));
    assert_eq!(totals.get("passed").and_then(Value::as_u64), Some(n as u64 - 1));
    assert_eq!(file.get("stopped"), Some(&Value::Null));
    // It is an experiment, never a qualification, and says so.
    let member = file.get("experiment").unwrap();
    assert_eq!(member.get("qualification"), Some(&Value::Bool(false)));
    assert_eq!(member.get("thinking_tokens").and_then(Value::as_u64), Some(1024));
    assert_eq!(member.get("instruction_source").and_then(Value::as_str), Some("built_in"));
    assert_eq!((member.get("cases_shortened_to_fit"), member.get("cases_not_fitted")), (Some(&Value::from(0u64)), Some(&Value::from(0u64))));
    let fixture_set = file.get("report").and_then(|r| r.get("fixture_set")).and_then(Value::as_str).unwrap();
    assert!(fixture_set.starts_with(EXPERIMENT_SET_PREFIX));
    assert_eq!(fixture_set, experiment_set_id_with(&set, &V2, &Instruction::built_in(), Some(1024)));
    assert!(text.lines().next().unwrap().starts_with("EXPERIMENT, NOT A QUALIFICATION: thinking_tokens=1024 instruction=built_in "), "{text}");
    assert!(plain_file.get("experiment").is_none());

    // With an instruction file, two passes and a way to give way: the file's text, every call
    // asked twice, and the member names the file.
    let instruction = dir.path().join("instruction.txt");
    std::fs::write(&instruction, "Weigh each layer.\n").unwrap();
    let replies: Vec<String> = texts.iter().chain(&texts).map(|t| thinking_reply(usize::MAX, t)).collect();
    let extra = format!("--experiment-thinking 64 --experiment-instruction {} --repeat 2 --stop-when-slow 600", instruction.display());
    let (thought, text, file, _) = bodies(replies, &extra, "thinking-file.json");
    assert_eq!(thought.len(), 2 * n);
    assert!(thought.iter().all(|b| String::from_utf8_lossy(b).contains("Weigh each layer.") && String::from_utf8_lossy(b).contains("\"reasoning_budget_tokens\":64}")));
    let member = file.get("experiment").unwrap();
    assert_eq!(member.get("instruction_source").and_then(Value::as_str), Some("file"));
    assert_eq!(member.get("thinking_tokens").and_then(Value::as_u64), Some(64));
    assert_eq!(file.get("repeat").and_then(|r| r.get("passes_complete")).and_then(Value::as_u64), Some(2));
    assert!(text.lines().next().unwrap().starts_with("EXPERIMENT, NOT A QUALIFICATION: thinking_tokens=64 instruction=file "), "{text}");
    assert!(text.lines().last().unwrap().starts_with(&format!("calls={} seconds=", 2 * n)), "{text}");
}

/// Refused before any contact: an SSH gate profile, a context without room, a set of evidence
/// version 1. No report file.
#[test]
fn a_thinking_experiment_is_refused_before_any_contact_where_it_cannot_run() {
    let dir = tempdir();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let models = crate::verdict_eval::repeat::tests::loopback_models(dir.path(), port);
    let gated = dir.path().join("gated.toml");
    let text = std::fs::read_to_string(&models).unwrap();
    std::fs::write(&gated, text.replace("transport = \"http\"", "transport = \"ssh_gate\"").replace(&format!("endpoint = \"http://127.0.0.1:{port}/v1\"\n"), "")).unwrap();
    for (models, fixtures, extra, code) in [
        (&gated, EV2_FILE, "--experiment-thinking 256", "experiment_thinking_needs_http"),
        (&models, EV2_FILE, "--experiment-thinking 8192", "experiment_thinking_over_context"),
        (&models, V1_FILE, "--experiment-thinking 256", "experiment_needs_evidence_v2"),
    ] {
        let out = dir.path().join("never.json");
        let line: Vec<String> = format!(
            "report --fixtures {fixtures} --models {} --profile local-candidate --versions 2 --out {} --approved-window {extra}",
            models.display(),
            out.display()
        )
        .split_whitespace()
        .map(String::from)
        .collect();
        assert_eq!(main(&line).unwrap_err().code(), code, "{extra}");
        assert!(!out.exists());
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock, "no contact");
}

// ---- The instruction version (`--instruction-version N`).

#[test]
fn only_report_in_verdict_version_2_takes_an_instruction_version() {
    use crate::evidence_v2::InstructionVersion;
    let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
    let base = "report --fixtures f --models m --profile p --out o --approved-window";
    let parsed = parse_args(&args(&format!("{base} --versions 2 --instruction-version 2 --repeat 2"))).unwrap();
    let Command::ReportWith { report, options } = parsed else { panic!("{parsed:?}") };
    assert!(matches!(*report, Command::Report { repeat: 2, .. }));
    assert_eq!(options.instruction, InstructionVersion::V2);
    // Version 1 named on the line is the plain report, as without the option.
    let plain = parse_args(&args(&format!("{base} --versions 2 --instruction-version 1"))).unwrap();
    assert_eq!(plain, parse_args(&args(&format!("{base} --versions 2"))).unwrap());
    assert!(matches!(plain, Command::Report { .. }));
    for versions in ["1", "both"] {
        let refused = parse_args(&args(&format!("{base} --versions {versions} --instruction-version 2"))).unwrap_err();
        assert_eq!(refused.code(), "instruction_version_needs_verdict_v2");
    }
    for bad in [
        "--instruction-version 3",
        "--instruction-version 0",
        "--instruction-version two",
        "--instruction-version",
        "--instruction-version 2 --instruction-version 2",
        "--instruction-version 2 --experiment-instruction i",
        "--instruction-version 2 --experiment-thinking 256",
    ] {
        assert_eq!(parse_args(&args(&format!("{base} --versions 2 {bad}"))).unwrap_err().code(), "usage", "{bad}");
    }
    for verb in [
        "run --fixtures f --models m --profile p --out o --approved-window",
        "check --fixtures f",
        "training-export --fixtures f --out o",
        "generate-training --count 1 --seed 1 --out-set s --out-jsonl j",
    ] {
        assert_eq!(parse_args(&args(&format!("{verb} --instruction-version 2"))).unwrap_err().code(), "usage", "{verb}");
    }
}

/// The whole command with `--instruction-version 2` against a fake model on loopback: every
/// request carries version 2's text, the report names the version and the fixture set of the
/// set asked with it, and the same run without the option is the version 1 report.
#[test]
fn a_report_of_instruction_version_2_sends_its_text_and_names_its_set() {
    use crate::evidence_v2::InstructionVersion;
    let set = set_of(EV2_FILE);
    let n = plan(&set, &V2).len();
    let texts = right_texts(&set);
    let dir = tempdir();
    let reply = |text: &String| {
        serde_json::json!({"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}]}).to_string()
    };
    // A sentence of version 2 that version 1 does not have.
    let marker = "New, unusual or unexplained is not harm.";
    assert!(InstructionVersion::V2.text().contains(marker) && !InstructionVersion::V1.text().contains(marker));
    for chosen in [InstructionVersion::V1, InstructionVersion::V2] {
        let (port, server) = recording(texts.iter().map(reply).collect());
        let models = roomy_models(dir.path(), port);
        let out = dir.path().join(format!("instruction-{}.json", chosen.number()));
        let extra = if chosen == InstructionVersion::V2 { "--instruction-version 2" } else { "" };
        let text = main(&report_command(&models, &out, extra)).unwrap();
        let bodies = server.join().unwrap();
        assert_eq!(bodies.len(), n);
        assert!(bodies.iter().all(|b| String::from_utf8_lossy(b).contains(marker) == (chosen == InstructionVersion::V2)));
        assert!(bodies.iter().all(|b| !String::from_utf8_lossy(b).contains("instruction_version")), "the model never sees the member");
        let file = read_report(&out);
        let fixture_set = file.get("report").and_then(|r| r.get("fixture_set")).and_then(Value::as_str).unwrap();
        let asked = set.clone().with_instruction(chosen).unwrap();
        assert_eq!(fixture_set, crate::qualify::fixture_set_id(&asked, &V2));
        let totals = file.get("report").and_then(|r| r.get("totals")).unwrap();
        assert_eq!(totals.get("passed").and_then(Value::as_u64), Some(n as u64));
        if chosen == InstructionVersion::V2 {
            assert_eq!(file.get("instruction_version"), Some(&Value::from(2)));
            assert_eq!(text.lines().next(), Some("instruction_version=2"));
            assert_ne!(fixture_set, crate::qualify::fixture_set_id(&set, &V2));
        } else {
            assert!(file.get("instruction_version").is_none());
            assert!(!text.contains("instruction_version"));
        }
    }
}

/// Compare what the report actually hands the model (including the citation ids) with the
/// manager's fit_version result under the serving budget, both sides of the shortening boundary.
#[test]
fn serving_report_bytes_and_scope_match_the_manager_at_4096() {
    use crate::evidence_v2::{Context, EvidenceV2, InstructionVersion, Seed, fit_version};
    use crate::testkit::ev2;
    use crate::verdict_eval::ShownEvidence;

    let instruction = InstructionVersion::V2;
    let guard = profile().guard();
    assert_eq!((guard.budget().context_tokens, guard.budget().max_completion_tokens), (4096, 640));
    let mut layers = ev2::every_layer();
    layers.push(ev2::dns("192.0.2.10"));
    layers.push(ev2::explain_every_part());
    for layer in &mut layers {
        if let Context::CaseMembers(members) = layer {
            for member in &mut members.members {
                member.path = Some("/sample folder".repeat(13));
            }
        }
        if let Context::Nearby(near) = layer {
            for row in &mut near.other_cases {
                row.says = "An earlier login was recorded here. ".repeat(3).trim_end().to_owned();
            }
        }
    }
    let seed = Seed {
        head: ev2::head("large", spud_proto::types::Severity::Medium),
        rule: ev2::rule("5402", "Sudo was used to run a command as root.", "sudo", 3),
        facts: ev2::sudo("robin", &"make target ".repeat(18)),
    };
    let large = EvidenceV2::build(&ev2::machine(), &seed, &layers, &[]).unwrap();
    let mut set = set_of(EV2_FILE).with_instruction(instruction).unwrap();
    set.cases.truncate(1);
    for (doc, shortened) in [(ev2::first_slice_login(), false), (large, true)] {
        let live = fit_version(&doc, &guard, instruction).unwrap();
        assert_eq!(live.evidence != doc, shortened, "full request used {} tokens", guard.measure(&crate::evidence_v2::review_messages_ev2_with(&doc, instruction)).tokens);
        set.cases[0].seed = doc.seed_id().to_owned();
        set.cases[0].evidence = ShownEvidence::V2(Box::new(doc));
        let mut calls = 0;
        let give_way = GiveWay::default();
        let mut pace = Pace { gate: None, now: &|| 0.0, sleep: &|_| {}, clock: &|| 0.0, give_way: &give_way };
        ask_cases_paced(&set, &V2, &guard, 1, &mut pace, |bytes, scope| {
            assert_eq!(bytes, live.request);
            assert_eq!(scope.observed, live.scope.scope.observed);
            assert_eq!(scope.context_only, live.scope.scope.context_only);
            if shortened {
                assert_ne!(scope.observed, set.cases[0].scope().unwrap().observed);
            }
            calls += 1;
            answer(&set.cases[0], ContractVersion::V2, scope, false)
        }).unwrap();
        assert_eq!(calls, 1);
    }
}
