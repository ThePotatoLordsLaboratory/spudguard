//! `sg-verdict-eval`: check a fixture set, or run the version 1 against version 2 comparison.
//!
//! ```text
//! sg-verdict-eval check --fixtures FILE
//! sg-verdict-eval run --fixtures FILE --models MODELS.toml --profile ID [--ssh-gate GATE.toml]
//!                     --out REPORT.json --approved-window
//!                     [--permit PERMIT.json [--min-spacing-seconds N]]
//! sg-verdict-eval report --fixtures FILE --models MODELS.toml --profile ID --versions 1|2|both
//!                     [--ssh-gate GATE.toml] --out REPORT.json --approved-window
//!                     [--permit PERMIT.json [--min-spacing-seconds N]]
//!                     [--experiment-instruction INSTRUCTION.txt] [--repeat N]
//!                     [--not-after UNIX_SECONDS] [--stop-file PATH] [--stop-when-slow SECONDS]
//!                     [--experiment-thinking TOKENS] [--instruction-version 1|2]
//! sg-verdict-eval generate-training --count N --seed S --out-set SET.json --out-jsonl TRAIN.jsonl
//!                     [--holdout-families K]
//! sg-verdict-eval training-export --fixtures FILE --out TRAIN.jsonl
//! ```
//!
//! `check` reads the set and prints its digest, counts, and manager qualification IDs. It contacts nothing.
//!
//! `generate-training` makes `N` labelled practice cases from seed `S`
//! ([`super::training::generate`]): the JSON Lines a fine-tuning run reads, and the same cases as
//! set files in this format (one file, or parts `SET.part1.json`, `SET.part2.json`, ... of at most
//! [`super::training::SET_PART_CASES`] cases when there are more), so `report` can score a model
//! on them. With `--holdout-families K` it leaves `K` families out of both and writes their cases
//! only as the set `SET.holdout.json`, to score a tuned model on situations it never practised.
//! It prints the achieved counts and the files written. Every file is new; nothing is
//! overwritten. It contacts nothing.
//!
//! `training-export` writes the JSON Lines of a set the generator made (its note says so and
//! every case names its family; `training_set_not_generated` otherwise, since an export is meant
//! to leave the lab) whose every case carries a `target` answer (`training_case_without_target`
//! otherwise). It contacts nothing.
//!
//! `report` asks the named model each case in the versions chosen (`1`, `2`, or `both`: version
//! 1 then version 2 for each case), in the order the manager's qualification asks them
//! (must-pass cases first, then held-out cases, each in file order), one call each, no retry,
//! and writes the qualification's per-case report ([`crate::qualify::report`]): one line per
//! call with what was required, what the model gave and the first check that failed, then the
//! totals and the bounds, and the count of unsafe answers ([`crate::qualify::unsafe_answer`],
//! for information only). It gives no receipt. The file (owner-only, new) also holds the case
//! ids by case number and the seconds each call took; the terminal gets the report's text.
//! Both hold case ids, numbers and fixed codes only, never prompts or model text. A busy or
//! rate-limited reply, or a permit that is not granted, stops the run: the calls not made stay
//! open in the report, the file is still written, and the command ends with that code. The same
//! window and permit rules as `run` apply.
//!
//! **Answers move between runs** (`report --repeat N`, N from 2 to 5; 1, the default, is the
//! report as it always was, byte for byte). A model can answer the same case differently when
//! asked again, so a difference of a few cases between two reports proves nothing by itself.
//! With `--repeat N` every planned call is asked N times, one call each, in N passes over the
//! whole plan, so the repeats of one case are spread over the run. The report (`report` in the
//! file, and the text) is the first pass exactly as without the option; the file adds a member
//! `repeat` ([`super::repeat`]): per planned call, in the report's order, how many of its asks
//! were answered and passed and whether every answer was the same code, and in all how many
//! calls got answers that differed and how many passed every time. The text adds one line saying
//! so. The permit and the spacing apply to every call of every pass. A busy reply, or a permit
//! that is not granted, ends the run in whatever pass it comes; the file is written and says how
//! far it got (`passes_complete`, and each line's `asked`). The options that give way (below)
//! apply to every call of every pass too. It works with and without
//! `--experiment-instruction`; an experiment fits each document once and asks the same request
//! in every pass. `run`, `check`, `generate-training` and `training-export` refuse the option
//! (`usage`), as does a count out of range.
//!
//! **An instruction version** (`report --instruction-version N`, `report` only, at most once).
//! The built-in instruction has versions ([`crate::evidence_v2::instruction`]): 1, what every
//! manager has sent so far, and 2, the text measured as `r1s`. Version 1, the default, is the
//! report as it always was, byte for byte. With 2 every request carries version 2's text and the
//! member `instruction_version: 2` (the model is shown only the text): a different request for
//! every case, so a different request shape and fixture set id
//! ([`super::EvalSet::with_instruction`]), which no version 1 receipt matches. This is how version
//! 2 is measured before any manager sends it. It needs `--versions 2`
//! (`instruction_version_needs_verdict_v2`) and an evidence version 2 set
//! (`instruction_version_needs_evidence_v2`), and is refused with `--experiment-instruction` or
//! `--experiment-thinking` (`usage`): an experiment brings its own text. The file then has a
//! member `instruction_version` with the number, and the text starts with a line
//! `instruction_version=2`. `run`, `check`, `generate-training` and `training-export` refuse it.
//!
//! **Giving way** (`report` only, each option at most once; `run`, `check`,
//! `generate-training` and `training-export` refuse them with `usage`). A night run asks a shared
//! model server hundreds of calls, and a person's own work there must go first. Three options
//! make the run stop by itself and still write its report:
//!
//! - `--not-after UNIX_SECONDS` (a whole number of seconds since 1970). Before every call of every
//!   pass, before the permit is looked at: at or after that moment no call is made and the run
//!   stops with `window_closed`.
//! - `--stop-file PATH`. Before every call of every pass: while anything is at that path (a file,
//!   a folder, even a broken link) no call is made and the run stops with `stop_requested`. The
//!   file is only looked for, never read or removed. A look that fails for another reason than
//!   "not there" stops the run too. Create the file to stop a run between two calls.
//! - `--stop-when-slow SECONDS` (1 to 3600). After every call. A call that got no answer from the
//!   model's server ([`NO_ANSWER_CODES`]: `inference_deadline`, `inference_connect_failed`,
//!   `inference_transport_failed`, `inference_backend_unavailable`, `inference_unavailable`,
//!   `inference_clock_reversed`) stops the run with its own code, and the call stays open, as
//!   for a busy reply. A call that was answered (a verdict, or a reply the validator refuses) but
//!   took longer than SECONDS keeps its answer, and the run stops with `slow_call`. A reply that
//!   came but was cut off or unreadable is an answer.
//!
//! When the permit gate waits out the spacing, the first two are looked at again after the wait.
//! A stop of this kind is like a busy reply: no further call in any pass, the calls not made stay
//! open, the file is still written, and the command ends with the code (on standard error, exit
//! status 2, as for every refusal). With any of the three options the file's `stopped` holds the
//! code that ended the run in whatever pass it came; without them `stopped` is what it always was,
//! the first pass's stop only (a stop in a later pass shows in `repeat`). Without the three
//! options a run is what it was before them, byte for byte. A call already under way is not cut
//! short: the profile's own `timeout_seconds` bounds it. The seconds in `call_seconds` are read
//! from a clock that only goes forward ([`std::time::Instant`]).
//!
//! **An instruction experiment** (`report --experiment-instruction FILE`) asks the same cases in
//! the same way, with the file's text as the request's `instruction` in place of the built-in
//! one ([`super::experiment`]). It is for trying a new instruction text against a set without a
//! build. It is taken only by `report`, only with `--versions 2`
//! (`experiment_needs_verdict_v2`) and only for an evidence version 2 set
//! (`experiment_needs_evidence_v2`); `run`, `check`, `generate-training` and `training-export`
//! refuse the option (`usage`). The file must be a regular file of at most 16,384 bytes, valid
//! UTF-8, not empty, with no control character but a line feed; one trailing line feed is
//! dropped (`experiment_instruction_unreadable`, `_not_regular_file`, `_too_large`,
//! `_not_utf8`, `_empty`, `_control_character`). It is read once, before the model configuration
//! is read and before any model is contacted. Each case's document is fitted to the profile as
//! the manager fits it, measured with the new text: a longer text leaves less room, so the
//! normal shortening may start earlier. A document that does not fit even so is answered
//! `refused:evidence_over_budget` with no call, and the run goes on. Everything else is what
//! `report` does: the system line, the answer format, the validator, the judge, one call per
//! case, no retry, the same window and permit rules.
//!
//! The file of an experiment has a member `experiment` (`instruction_sha256` of the text used,
//! `instruction_bytes`, `cases_shortened_to_fit`, `cases_not_fitted`, `qualification: false`);
//! a normal report has none. Its report's `fixture_set` is not a qualification id: it starts
//! with `experiment-` and differs for two texts and for two sets, and no receipt lookup or
//! manager start accepts it. The text starts with one line that says it is an experiment and
//! not a qualification, with the digest and the byte count.
//!
//! **A thinking experiment** (`report --experiment-thinking TOKENS`, TOKENS from 64 to 8192,
//! `usage` outside) asks whether a model that can think before it answers judges the cases
//! better when it may. The rules of the instruction experiment apply: `report` only,
//! `--versions 2` only, an evidence version 2 set only, the same codes. It runs alone (with the
//! built-in instruction), with `--experiment-instruction`, with `--repeat` and with the options
//! that give way. Only an HTTP profile can take it: the SSH gate builds its own request on the
//! far side, so such a profile is refused before any contact (`experiment_thinking_needs_http`).
//! Each request is exactly what `report` sends for that case, with three changes:
//! `chat_template_kwargs.enable_thinking` is `true`, `max_tokens` is the profile's
//! `output_tokens + TOKENS` (one ceiling for the thinking and the answer), and a member
//! `reasoning_budget_tokens` with TOKENS is added at the end. That last member is one server
//! family's setting for how much of the ceiling the thinking may take; a server that does not know
//! it may ignore it or refuse the request. Each document is fitted to the room left with that
//! larger completion budget (the context, less `output_tokens + TOKENS`, less the usual reserve);
//! a document that does not fit is answered `refused:evidence_over_budget` with no call, and the
//! run goes on. A profile whose context would leave fewer than 128 prompt tokens is refused
//! before any contact (`experiment_thinking_over_context`). The reply is read as always: only
//! `content`. The thinking (`reasoning_content`) is never read, kept, logged or written. An answer
//! cut off by the token limit (often with an empty `content`) is that call's failure
//! (`inference_generation_incomplete`) and the run goes on; under `--stop-when-slow` it stops the
//! run only if it was also slow. A thinking call takes longer: the profile's `timeout_seconds`
//! must allow for it, or every call ends as `inference_deadline`.
//!
//! The file's `experiment` member then adds `thinking_tokens` and `instruction_source`
//! (`built_in` or `file`); `instruction_sha256` and `instruction_bytes` describe the text used,
//! the built-in one too. The fixture set (`experiment-...`) names the budget, so two budgets,
//! and thinking on and off, give two ids. The text's first line says it is an experiment, not a
//! qualification, and names the budget and the source. An instruction experiment without
//! thinking writes what it always did. The profile file does not change: no new setting, the
//! 640-token cap on `output_tokens` stays; the budget is only on this command line.
//!
//! **An experiment's numbers are never a qualification** and are never carried into a statement
//! about a deployed build. An instruction that did well in an experiment still goes through a
//! normal measured change of the built-in instruction (a build, a new request shape and fixture
//! set id, a qualification) before any manager sends it. Nothing the manager or
//! `spudd qualify-model` calls can take an instruction or send a thinking request: the code that
//! carries either is private to this crate, and the requests of every other caller are unchanged
//! (pinned by tests).
//!
//! `run` asks the named model each case twice, version 1 then version 2, one call each, in file
//! order, with no retry. It refuses before reading anything else unless `--approved-window` is
//! given: a person must first have an approved evaluation window and have checked that the
//! shared model host has nothing waiting. A busy or rate-limited reply stops the run at once.
//! The report is written owner-only to a new file; it holds counts, case ids and fixed codes,
//! never prompts or model text. Output on the terminal is one line of fixed codes.
//!
//! **The permit.** A profile whose transport can reach the shared model host (an SSH gate, or an
//! HTTP endpoint that is not on loopback: [`permit::needs_permit`]) is run only with
//! `--permit FILE`, a model permit as the manager reads it ([`permit`]). The permit is checked
//! before every call, and the calls are spaced at least [`permit::MIN_SPACING_SECONDS`] apart
//! (`--min-spacing-seconds` may only make that larger). The first permit that is not granted
//! ends the run with its code and no report. Nothing switches the permit off for such a profile.
//! A loopback HTTP profile runs as it always did.

use super::{EvalSet, MEMBER_BOUNDS, compare_with_guard, load_set, score};
use crate::error::{AiError, AiResult, ensure};
use crate::qualify::{Ask, Got};
use spud_proto::Value;
use spud_proto::types::verdict::ContractVersion;
use std::path::PathBuf;

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Read and check a fixture set.
    Check {
        /// Fixture set file.
        fixtures: PathBuf,
    },
    /// Run the comparison.
    Run {
        /// Fixture set file.
        fixtures: PathBuf,
        /// Trusted model configuration.
        models: PathBuf,
        /// Profile id in it.
        profile: String,
        /// Operator's SSH gate connection, for an SSH gate profile.
        ssh_gate: Option<PathBuf>,
        /// New report file.
        out: PathBuf,
    },
    /// Run the comparison under a model permit (see [`permit`]). Needed for a profile that can
    /// reach the shared model host.
    RunPermitted {
        /// Fixture set file.
        fixtures: PathBuf,
        /// Trusted model configuration.
        models: PathBuf,
        /// Profile id in it.
        profile: String,
        /// Operator's SSH gate connection, for an SSH gate profile.
        ssh_gate: Option<PathBuf>,
        /// New report file.
        out: PathBuf,
        /// The model permit file.
        permit: PathBuf,
        /// Seconds between calls, at least [`permit::MIN_SPACING_SECONDS`].
        min_spacing_seconds: u64,
    },
    /// The per-case report of the qualification for one profile, in the versions chosen.
    Report {
        /// Fixture set file.
        fixtures: PathBuf,
        /// Trusted model configuration.
        models: PathBuf,
        /// Profile id in it.
        profile: String,
        /// Operator's SSH gate connection, for an SSH gate profile.
        ssh_gate: Option<PathBuf>,
        /// New report file.
        out: PathBuf,
        /// The versions asked, in order: `[V1]`, `[V2]` or `[V1, V2]`.
        versions: Vec<ContractVersion>,
        /// The model permit file and the seconds between calls, for a profile that needs one.
        permit: Option<(PathBuf, u64)>,
        /// Passes over the plan (`--repeat`, 1 to [`super::repeat::MAX_REPEAT`]; 1 is the plain
        /// report).
        repeat: usize,
    },
    /// [`Command::Report`] with an instruction text from a file in place of the built-in one
    /// (`--experiment-instruction`): an instruction experiment, never a qualification
    /// ([`super::experiment`]). Evidence version 2 sets in verdict version 2 only.
    ReportExperiment {
        /// Fixture set file.
        fixtures: PathBuf,
        /// Trusted model configuration.
        models: PathBuf,
        /// Profile id in it.
        profile: String,
        /// Operator's SSH gate connection, for an SSH gate profile.
        ssh_gate: Option<PathBuf>,
        /// New report file.
        out: PathBuf,
        /// The model permit file and the seconds between calls, for a profile that needs one.
        permit: Option<(PathBuf, u64)>,
        /// The instruction file.
        instruction: PathBuf,
        /// Passes over the plan, as for [`Command::Report`].
        repeat: usize,
    },
    /// [`Command::Report`] or [`Command::ReportExperiment`] with the options added after them
    /// (`--not-after`, `--stop-file`, `--stop-when-slow`, `--experiment-thinking`): the same run,
    /// which gives way as [`GiveWay`] says, and with thinking a thinking experiment. Parsed only
    /// when one of those options is given, so a command line without them gives the variants it
    /// always gave.
    ReportWith {
        /// The report as it would be without the options.
        report: Box<Command>,
        /// The options.
        options: ReportOptions,
    },
    /// Generate labelled practice cases.
    GenerateTraining {
        /// Practice cases.
        count: usize,
        /// The seed of every random choice.
        seed: u64,
        /// The set file (or the name its parts are made from).
        out_set: PathBuf,
        /// The JSON Lines file.
        out_jsonl: PathBuf,
        /// Families left out and written as the hold-out set.
        holdout_families: usize,
    },
    /// The JSON Lines of a labelled set whose cases carry target answers.
    TrainingExport {
        /// Fixture set file.
        fixtures: PathBuf,
        /// New JSON Lines file.
        out: PathBuf,
    },
}

/// Parse `generate-training`'s flags.
fn parse_generate(rest: &[String]) -> AiResult<Command> {
    let (mut count, mut seed, mut out_set, mut out_jsonl, mut holdout) = (None, None, None, None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let slot = match flag.as_str() {
            "--count" => &mut count,
            "--seed" => &mut seed,
            "--out-set" => &mut out_set,
            "--out-jsonl" => &mut out_jsonl,
            "--holdout-families" => &mut holdout,
            _ => return Err(AiError::rejected("usage")),
        };
        ensure(slot.is_none(), "usage")?;
        *slot = Some(it.next().cloned().ok_or(AiError::rejected("usage"))?);
    }
    let number = |v: Option<String>| -> AiResult<u64> { v.ok_or(AiError::rejected("usage"))?.parse::<u64>().map_err(|_| AiError::rejected("usage")) };
    let holdout_families = match holdout {
        None => 0,
        some => number(some)? as usize,
    };
    Ok(Command::GenerateTraining {
        count: number(count)? as usize,
        seed: number(seed)?,
        out_set: PathBuf::from(out_set.ok_or(AiError::rejected("usage"))?),
        out_jsonl: PathBuf::from(out_jsonl.ok_or(AiError::rejected("usage"))?),
        holdout_families,
    })
}

/// `--versions`: `1`, `2` or `both`.
pub fn parse_versions(text: &str) -> AiResult<Vec<ContractVersion>> {
    match text {
        "1" => Ok(vec![ContractVersion::V1]),
        "2" => Ok(vec![ContractVersion::V2]),
        "both" => Ok(vec![ContractVersion::V1, ContractVersion::V2]),
        _ => Err(AiError::rejected("usage")),
    }
}

/// Parse arguments (without the program name). `run` without `--approved-window` is refused
/// here, before any file is read.
pub fn parse_args(args: &[String]) -> AiResult<Command> {
    let (verb, rest) = args.split_first().ok_or(AiError::rejected("usage"))?;
    if verb == "generate-training" {
        return parse_generate(rest);
    }
    let mut fixtures = None;
    let mut models = None;
    let mut profile = None;
    let mut ssh_gate = None;
    let mut out = None;
    let mut permit = None;
    let mut spacing = None;
    let mut versions = None;
    let mut experiment = None;
    let mut repeat = None;
    let mut not_after = None;
    let mut stop_file = None;
    let mut stop_when_slow = None;
    let mut thinking = None;
    let mut instruction_version = None;
    let mut approved = false;
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let mut value = || it.next().cloned().ok_or(AiError::rejected("usage"));
        let slot = match flag.as_str() {
            "--fixtures" => &mut fixtures,
            "--models" => &mut models,
            "--profile" => &mut profile,
            "--ssh-gate" => &mut ssh_gate,
            "--out" => &mut out,
            "--permit" => &mut permit,
            "--min-spacing-seconds" => &mut spacing,
            "--versions" => &mut versions,
            "--experiment-instruction" => &mut experiment,
            "--repeat" => &mut repeat,
            "--not-after" => &mut not_after,
            "--stop-file" => &mut stop_file,
            "--stop-when-slow" => &mut stop_when_slow,
            "--experiment-thinking" => &mut thinking,
            "--instruction-version" => &mut instruction_version,
            "--approved-window" => {
                ensure(!approved, "usage")?;
                approved = true;
                continue;
            }
            _ => return Err(AiError::rejected("usage")),
        };
        ensure(slot.is_none(), "usage")?;
        *slot = Some(value()?);
    }
    let fixtures = PathBuf::from(fixtures.ok_or(AiError::rejected("usage"))?);
    // Only `report` takes an instruction text, a repeat count or a way to give way.
    let newer = not_after.is_some()
        || stop_file.is_some()
        || stop_when_slow.is_some()
        || thinking.is_some()
        || instruction_version.is_some();
    ensure((experiment.is_none() && repeat.is_none() && !newer) || verb == "report", "usage")?;
    let give_way = GiveWay {
        not_after: not_after.map(|text| text.parse::<u64>().map_err(|_| AiError::rejected("usage"))).transpose()?,
        stop_file: stop_file.map(PathBuf::from),
        stop_when_slow: stop_when_slow
            .map(|text| {
                text.parse::<u64>().ok().filter(|n| (1..=MAX_STOP_WHEN_SLOW_SECONDS).contains(n)).ok_or(AiError::rejected("usage"))
            })
            .transpose()?,
    };
    let thinking_tokens = thinking
        .map(|text| {
            text.parse::<u32>()
                .ok()
                .filter(|n| (super::experiment::MIN_THINKING_TOKENS..=super::experiment::MAX_THINKING_TOKENS).contains(n))
                .ok_or(AiError::rejected("usage"))
        })
        .transpose()?;
    // A built-in instruction version: not with an experiment, which brings its own text.
    let instruction = match instruction_version {
        None => crate::evidence_v2::InstructionVersion::V1,
        Some(text) => {
            ensure(experiment.is_none() && thinking_tokens.is_none(), "usage")?;
            crate::evidence_v2::InstructionVersion::parse(&text).map_err(|_| AiError::rejected("usage"))?
        }
    };
    let repeat = match repeat {
        None => 1,
        Some(text) => text.parse::<usize>().ok().filter(|n| (1..=super::repeat::MAX_REPEAT).contains(n)).ok_or(AiError::rejected("usage"))?,
    };
    match verb.as_str() {
        "check" => {
            ensure(
                models.is_none()
                    && profile.is_none()
                    && ssh_gate.is_none()
                    && out.is_none()
                    && permit.is_none()
                    && spacing.is_none()
                    && versions.is_none()
                    && !approved,
                "usage",
            )?;
            Ok(Command::Check { fixtures })
        }
        "training-export" => {
            ensure(
                models.is_none() && profile.is_none() && ssh_gate.is_none() && permit.is_none() && spacing.is_none() && versions.is_none() && !approved,
                "usage",
            )?;
            Ok(Command::TrainingExport { fixtures, out: PathBuf::from(out.ok_or(AiError::rejected("usage"))?) })
        }
        "run" | "report" => {
            ensure(approved, "evaluation_window_not_approved")?;
            let models = PathBuf::from(models.ok_or(AiError::rejected("usage"))?);
            let profile = profile.ok_or(AiError::rejected("usage"))?;
            let ssh_gate = ssh_gate.map(PathBuf::from);
            let out = PathBuf::from(out.ok_or(AiError::rejected("usage"))?);
            let permit = match permit {
                None => {
                    ensure(spacing.is_none(), "usage")?;
                    None
                }
                Some(permit) => {
                    let min_spacing_seconds = match spacing {
                        None => permit::MIN_SPACING_SECONDS,
                        Some(text) => text.parse::<u64>().map_err(|_| AiError::rejected("usage"))?,
                    };
                    ensure(
                        (permit::MIN_SPACING_SECONDS..=permit::MAX_SPACING_SECONDS).contains(&min_spacing_seconds),
                        "model_spacing_out_of_range",
                    )?;
                    Some((PathBuf::from(permit), min_spacing_seconds))
                }
            };
            if verb == "report" {
                let versions = parse_versions(&versions.ok_or(AiError::rejected("usage"))?)?;
                if thinking_tokens.is_some() {
                    super::experiment::check_versions(&versions)?;
                }
                ensure(
                    instruction == crate::evidence_v2::InstructionVersion::V1 || versions == [ContractVersion::V2],
                    "instruction_version_needs_verdict_v2",
                )?;
                let report = if let Some(instruction) = experiment {
                    super::experiment::check_versions(&versions)?;
                    let instruction = PathBuf::from(instruction);
                    Command::ReportExperiment { fixtures, models, profile, ssh_gate, out, permit, instruction, repeat }
                } else {
                    Command::Report { fixtures, models, profile, ssh_gate, out, versions, permit, repeat }
                };
                let options = ReportOptions { give_way, thinking_tokens, instruction };
                if options == ReportOptions::default() {
                    return Ok(report);
                }
                return Ok(Command::ReportWith { report: Box::new(report), options });
            }
            ensure(versions.is_none(), "usage")?;
            Ok(match permit {
                None => Command::Run { fixtures, models, profile, ssh_gate, out },
                Some((permit, min_spacing_seconds)) => {
                    Command::RunPermitted { fixtures, models, profile, ssh_gate, out, permit, min_spacing_seconds }
                }
            })
        }
        _ => Err(AiError::rejected("usage")),
    }
}

fn read_set(path: &std::path::Path) -> AiResult<EvalSet> {
    let meta = std::fs::metadata(path).map_err(|_| AiError::rejected("eval_fixture_unreadable"))?;
    ensure(meta.is_file() && meta.len() <= super::MAX_FIXTURE_FILE_BYTES as u64, "eval_fixture_too_large")?;
    let bytes = std::fs::read(path).map_err(|_| AiError::rejected("eval_fixture_unreadable"))?;
    load_set(&bytes)
}

/// The one summary line for a set.
pub fn describe(set: &EvalSet) -> String {
    let held = set.cases.iter().filter(|c| c.split == super::Split::HeldOut).count();
    let inconsistent = set.cases.iter().filter(|c| c.rule_assessment == spud_proto::types::RuleAssessment::Inconsistent).count();
    let should = set.cases.iter().filter(|c| c.should_propose()).count();
    let manager_id = |version| match crate::qualify::versions_for_set(set, version) {
        Ok(versions) => crate::qualify::fixture_set_id(set, &versions),
        Err(err) => err.code().to_owned(),
    };
    format!(
        "fixture_set_sha256={} cases={} must_pass={} held_out={} inconsistent={} should_propose={} injection={} manager_v1_fixture_set={} manager_v2_fixture_set={}",
        set.digest,
        set.cases.len(),
        set.cases.len() - held,
        held,
        inconsistent,
        should,
        set.cases.iter().filter(|c| c.injection).count(),
        manager_id(ContractVersion::V1),
        manager_id(ContractVersion::V2),
    )
}

fn permit_gate(path: &std::path::Path, min_spacing_seconds: u64) -> permit::PermitGate {
    let settings = permit::PermitSettings {
        path: path.to_path_buf(),
        max_age_seconds: permit::DEFAULT_MAX_AGE_SECONDS,
        quiet_seconds: permit::DEFAULT_QUIET_SECONDS,
    };
    permit::PermitGate::new(settings, min_spacing_seconds)
}

/// A path with `.<part>` put before its extension: `set.json` and `holdout` give
/// `set.holdout.json`.
pub fn with_part(path: &std::path::Path, part: &str) -> PathBuf {
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let name = match path.extension() {
        Some(ext) => format!("{stem}.{part}.{}", ext.to_string_lossy()),
        None => format!("{stem}.{part}"),
    };
    path.with_file_name(name)
}

fn write_new(path: &std::path::Path, text: &str) -> AiResult<()> {
    ensure(!path.exists(), "training_output_exists")?;
    spud_store::fs::write_private_file_atomic(path, text.as_bytes())?;
    Ok(())
}

fn generate_training(count: usize, seed: u64, out_set: &std::path::Path, out_jsonl: &std::path::Path, holdout_families: usize) -> AiResult<String> {
    let options = super::training::Options { count, seed, holdout_families, ..super::training::Options::default() };
    options.check()?;
    // Every file is new: refused before anything is generated.
    let holdout_path = with_part(out_set, "holdout");
    ensure(!out_set.exists() && !out_jsonl.exists() && !holdout_path.exists() && !with_part(out_set, "part1").exists(), "training_output_exists")?;
    let generated = super::training::generate(&options)?;
    let parts = super::training::set_parts(&generated.training, false)?;
    let mut files = Vec::new();
    let names: Vec<PathBuf> =
        if parts.len() == 1 { vec![out_set.to_path_buf()] } else { (1..=parts.len()).map(|n| with_part(out_set, &format!("part{n}"))).collect() };
    for (name, text) in names.iter().zip(&parts) {
        write_new(name, text)?;
        files.push(name.display().to_string());
    }
    write_new(out_jsonl, &super::training::jsonl_text(&generated.training)?)?;
    files.push(out_jsonl.display().to_string());
    let mut line = super::training::stats(&generated.training);
    if !generated.holdout.is_empty() {
        write_new(&holdout_path, &super::training::set_text(&generated.holdout, true)?)?;
        files.push(holdout_path.display().to_string());
        line.push_str(&format!(
            "\nholdout_families=[{}] holdout: {}",
            generated.holdout_families.join(","),
            super::training::stats(&generated.holdout)
        ));
    }
    line.push_str(&format!("\nwritten: {}", files.join(" ")));
    Ok(line)
}

/// Run a parsed command. Only `Run`, `RunPermitted` and `Report` contact a model.
pub fn execute(command: &Command) -> AiResult<String> {
    match command {
        Command::GenerateTraining { count, seed, out_set, out_jsonl, holdout_families } => {
            generate_training(*count, *seed, out_set, out_jsonl, *holdout_families)
        }
        Command::TrainingExport { fixtures, out } => {
            ensure(!out.exists(), "training_output_exists")?;
            let meta = std::fs::metadata(fixtures).map_err(|_| AiError::rejected("eval_fixture_unreadable"))?;
            ensure(meta.is_file() && meta.len() <= super::MAX_FIXTURE_FILE_BYTES as u64, "eval_fixture_too_large")?;
            let bytes = std::fs::read(fixtures).map_err(|_| AiError::rejected("eval_fixture_unreadable"))?;
            let text = super::training::export_set(&bytes)?;
            write_new(out, &text)?;
            Ok(format!("cases={} written: {}", text.lines().count(), out.display()))
        }
        Command::Report { .. } | Command::ReportExperiment { .. } => report_with(command, &ReportOptions::default()),
        Command::ReportWith { report, options } => report_with(report, options),
        Command::Check { fixtures } => Ok(describe(&read_set(fixtures)?)),
        Command::Run { fixtures, models, profile, ssh_gate, out } => {
            run(fixtures, models, profile, ssh_gate.as_deref(), out, None)
        }
        Command::RunPermitted { fixtures, models, profile, ssh_gate, out, permit, min_spacing_seconds } => {
            run(fixtures, models, profile, ssh_gate.as_deref(), out, Some(permit_gate(permit, *min_spacing_seconds)))
        }
    }
}

/// `report`, plain or an experiment, with `options`.
fn report_with(command: &Command, options: &ReportOptions) -> AiResult<String> {
    match command {
        Command::Report { fixtures, models, profile, ssh_gate, out, versions, permit, repeat } => {
            let gate = permit.as_ref().map(|(path, spacing)| permit_gate(path, *spacing));
            case_report(fixtures, models, profile, ssh_gate.as_deref(), out, versions, gate, None, *repeat, options)
        }
        Command::ReportExperiment { fixtures, models, profile, ssh_gate, out, permit, instruction, repeat } => {
            let gate = permit.as_ref().map(|(path, spacing)| permit_gate(path, *spacing));
            let versions = [ContractVersion::V2];
            case_report(fixtures, models, profile, ssh_gate.as_deref(), out, &versions, gate, Some(instruction), *repeat, options)
        }
        _ => Err(AiError::rejected("usage")),
    }
}

/// The options of `report` added after `--repeat`. The default is a report as it was before them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportOptions {
    /// When the run gives way to other work on the model's server.
    pub give_way: GiveWay,
    /// `--experiment-thinking`: a thinking experiment with this many tokens of room for the
    /// thinking ([`super::experiment`]), with the instruction file of
    /// [`Command::ReportExperiment`] or the built-in instruction.
    pub thinking_tokens: Option<u32>,
    /// `--instruction-version`: the built-in instruction version the requests carry
    /// ([`crate::evidence_v2::instruction`]); version 1 is the report as it always was.
    pub instruction: crate::evidence_v2::InstructionVersion,
}

/// The stop code of `--not-after`: the moment has come, no call is made.
pub const WINDOW_CLOSED: &str = "window_closed";
/// The stop code of `--stop-file`: something exists at the path, no call is made.
pub const STOP_REQUESTED: &str = "stop_requested";
/// The stop code of `--stop-when-slow` for a call that was answered but took too long. Its
/// answer is kept.
pub const SLOW_CALL: &str = "slow_call";
/// The largest `--stop-when-slow`, in seconds.
pub const MAX_STOP_WHEN_SLOW_SECONDS: u64 = 3600;
/// The codes that mean the model's server gave no answer to a call: the time ran out
/// (`inference_deadline`), no connection was made or it broke (`inference_connect_failed`,
/// `inference_transport_failed`: the SSH program failed, too), the server replied with an error
/// status, 429 and 503 among them (`inference_backend_unavailable`, also the SSH gate's own
/// reason), and the SSH gate said it could not ask its model (`inference_unavailable`, also its
/// answer when another model than the one asked for replied; `inference_clock_reversed`).
/// Under `--stop-when-slow` such a call stops the run and stays open. A reply that came but was
/// cut off, too long or unreadable is an answer, not one of these.
pub const NO_ANSWER_CODES: [&str; 6] = [
    "inference_deadline",
    "inference_connect_failed",
    "inference_transport_failed",
    "inference_backend_unavailable",
    "inference_unavailable",
    "inference_clock_reversed",
];

/// When a `report` run gives way to other work on the model's server, so that a person's work
/// there goes first. The default never gives way beyond what a run always did (a busy reply, a
/// permit not granted).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GiveWay {
    /// `--not-after`: no call is made at or after this moment (seconds since 1970).
    pub not_after: Option<u64>,
    /// `--stop-file`: no call is made while anything exists at this path.
    pub stop_file: Option<PathBuf>,
    /// `--stop-when-slow`: the run stops after a call that got no answer, or that took longer
    /// than this many seconds.
    pub stop_when_slow: Option<u64>,
}

impl GiveWay {
    /// Whether any option is set.
    pub fn is_set(&self) -> bool {
        *self != Self::default()
    }

    /// The stop code before a call, if the run must stop: the moment of `not_after` has come
    /// ([`WINDOW_CLOSED`]), or something exists at `stop_file` ([`STOP_REQUESTED`]). The file is
    /// only looked for, never read or removed; a look that fails for any reason but "not there"
    /// stops the run too, since it cannot say the way is clear. `now` is read only for
    /// `not_after`.
    pub fn before_call(&self, now: &dyn Fn() -> f64) -> Option<&'static str> {
        if let Some(moment) = self.not_after
            && now() >= moment as f64
        {
            return Some(WINDOW_CLOSED);
        }
        if let Some(path) = &self.stop_file {
            match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Some(STOP_REQUESTED),
            }
        }
        None
    }

    /// After a call that failed with `code` (or `None` for a verdict) and took `seconds`: the
    /// stop code and whether the answer is kept, if the run must stop. Only with
    /// `stop_when_slow`: a [`NO_ANSWER_CODES`] failure stops with its own code and is not kept;
    /// any other answer that took longer than the limit is kept and stops with [`SLOW_CALL`].
    pub fn after_call(&self, code: Option<&'static str>, seconds: f64) -> Option<(&'static str, bool)> {
        let limit = self.stop_when_slow?;
        if let Some(code) = code
            && NO_ANSWER_CODES.contains(&code)
        {
            return Some((code, false));
        }
        (seconds > limit as f64).then_some((SLOW_CALL, true))
    }
}

/// The clocks, the permit gate and the limits of one `report` loop.
pub(crate) struct Pace<'a, 'g> {
    /// Admits every call, when there is one.
    pub(crate) gate: Option<&'g mut permit::PermitGate>,
    /// Seconds since 1970: the permit and `--not-after`.
    pub(crate) now: &'a dyn Fn() -> f64,
    /// Waits out the permit's spacing.
    pub(crate) sleep: &'a dyn Fn(f64),
    /// Seconds on a clock that only goes forward, from any start: how long a call took.
    pub(crate) clock: &'a dyn Fn() -> f64,
    /// When the run gives way.
    pub(crate) give_way: &'a GiveWay,
}

/// A clock for [`Pace::clock`] that reads [`std::time::Instant`]: what a real run times its
/// calls with.
fn instant_clock() -> impl Fn() -> f64 {
    let start = std::time::Instant::now();
    move || start.elapsed().as_secs_f64()
}

/// `schema` of the file `report` writes.
pub const CASE_REPORT_SCHEMA: &str = "spudguard.verdict-eval-case-report.v1";

/// What the calls of a `report` run got.
#[derive(Debug, Default)]
pub struct CaseRun {
    /// The answer to each call made.
    pub answers: std::collections::BTreeMap<Ask, Got>,
    /// Seconds each call made took.
    pub seconds: std::collections::BTreeMap<Ask, f64>,
    /// The code that stopped the run early, if one did.
    pub stopped: Option<&'static str>,
}

/// Ask every call of the qualification plan ([`crate::qualify::plan`]) once, in its order. Each
/// call is first admitted by `gate` when there is one. A pacing reply ([`super::STOP_CODES`]) or
/// a permit refusal stops the run: no further call is made, and the calls not made stay open.
pub fn ask_cases(
    set: &EvalSet,
    versions: &[ContractVersion],
    gate: Option<&mut permit::PermitGate>,
    now: &dyn Fn() -> f64,
    sleep: &dyn Fn(f64),
    call: impl FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
) -> AiResult<CaseRun> {
    Ok(ask_cases_repeated(set, versions, 1, gate, now, sleep, call)?.0)
}

/// [`ask_cases`] in `passes` passes over the whole plan (`report --repeat`): the first pass is
/// exactly [`ask_cases`]; each later pass asks every call again, in the same order, with the
/// request built for the first. The gate admits every call of every pass. A stop in any pass
/// ends the run there; the passes after it are not made. Gives the first pass and the later
/// ones.
pub fn ask_cases_repeated(
    set: &EvalSet,
    versions: &[ContractVersion],
    passes: usize,
    gate: Option<&mut permit::PermitGate>,
    now: &dyn Fn() -> f64,
    sleep: &dyn Fn(f64),
    call: impl FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
) -> AiResult<(CaseRun, Vec<CaseRun>)> {
    let clock = instant_clock();
    let give_way = GiveWay::default();
    let mut pace = Pace { gate, now, sleep, clock: &clock, give_way: &give_way };
    ask_cases_paced(set, versions, &crate::budget::DEFAULT_GUARD, passes, &mut pace, call)
}

/// [`ask_cases_repeated`] with its clocks, gate and limits in `pace`: a call is not made when
/// [`GiveWay::before_call`] says to stop, and the run stops after a call when
/// [`GiveWay::after_call`] says so.
pub(crate) fn ask_cases_paced(
    set: &EvalSet,
    versions: &[ContractVersion],
    guard: &crate::budget::PromptGuard<'_>,
    passes: usize,
    pace: &mut Pace<'_, '_>,
    call: impl FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
) -> AiResult<(CaseRun, Vec<CaseRun>)> {
    let build = |case: &super::EvalCase, version: ContractVersion| -> AiResult<Built> {
        match case.serving_request(version, guard) {
            Err(error) if error.code() != "evidence_over_budget" => Err(error),
            built => Ok(built),
        }
    };
    ask_planned(set, versions, passes, pace, build, call)
}

/// The request of one call and its scope, or the code of why there is none for this case (an
/// experiment's document that does not fit): that case is answered with the code, with no call.
type Built = Result<(Vec<u8>, crate::verdict::VerdictScope), AiError>;

/// What the first pass built for one planned call, for the later passes.
enum Kept {
    /// The request and its scope.
    Call(Vec<u8>, crate::verdict::VerdictScope),
    /// The answer given without a call.
    Answer(Got),
}

/// One call: let through by [`GiveWay::before_call`], admitted by the gate, made, timed and
/// its answer kept. `true` when the run stops here: a reason to give way before the call (no
/// call), a refused permit (no call), a pacing reply (its answer is not kept), or a reason to
/// give way after it ([`GiveWay::after_call`]: a call with no answer is not kept, a slow answer
/// is).
fn call_once<F>(
    run: &mut CaseRun,
    ask: Ask,
    request: &[u8],
    scope: &crate::verdict::VerdictScope,
    pace: &mut Pace<'_, '_>,
    call: &mut F,
) -> bool
where
    F: FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
{
    if let Some(code) = pace.give_way.before_call(pace.now) {
        run.stopped = Some(code);
        return true;
    }
    if let Some(gate) = pace.gate.as_deref_mut() {
        if let Err(code) = gate.before_call(pace.now, pace.sleep) {
            run.stopped = Some(code);
            return true;
        }
        // The gate may have waited out the spacing: look again before the call.
        if let Some(code) = pace.give_way.before_call(pace.now) {
            run.stopped = Some(code);
            return true;
        }
    }
    let started = (pace.clock)();
    let result = call(request, scope);
    let seconds = ((pace.clock)() - started).max(0.0);
    run.seconds.insert(ask, seconds);
    let code = result.as_ref().err().map(AiError::code);
    if let Some(code) = code
        && let Some(code) = super::STOP_CODES.iter().find(|c| **c == code)
    {
        run.stopped = Some(code);
        return true;
    }
    match pace.give_way.after_call(code, seconds) {
        None => {
            run.answers.insert(ask, Got::from_result(&result));
            false
        }
        Some((code, keep)) => {
            if keep {
                run.answers.insert(ask, Got::from_result(&result));
            }
            run.stopped = Some(code);
            true
        }
    }
}

/// [`ask_cases_repeated`] with the request of each call made by `build`, once, in the first pass.
/// An `Err` from `build` ends the run as it always did; an `Ok(Err(code))` is that call's answer,
/// made without the gate or a call, in every pass, and the run goes on.
fn ask_planned(
    set: &EvalSet,
    versions: &[ContractVersion],
    passes: usize,
    pace: &mut Pace<'_, '_>,
    mut build: impl FnMut(&super::EvalCase, ContractVersion) -> AiResult<Built>,
    mut call: impl FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
) -> AiResult<(CaseRun, Vec<CaseRun>)> {
    let asks = crate::qualify::plan(set, versions);
    let mut kept = Vec::with_capacity(asks.len());
    let mut first = CaseRun::default();
    for ask in &asks {
        let case = set.cases.get(ask.position).ok_or(AiError::rejected("invalid_qualification_set"))?;
        match build(case, ask.version)? {
            Ok((request, scope)) => {
                let stop = call_once(&mut first, *ask, &request, &scope, pace, &mut call);
                if stop {
                    break;
                }
                kept.push(Kept::Call(request, scope));
            }
            Err(not_asked) => {
                let got = Got::from_result(&Err(not_asked));
                first.answers.insert(*ask, got.clone());
                kept.push(Kept::Answer(got));
            }
        }
    }
    let mut more = Vec::new();
    if first.stopped.is_none() {
        for _ in 1..passes {
            let mut again = CaseRun::default();
            for (ask, k) in asks.iter().zip(&kept) {
                match k {
                    Kept::Answer(got) => {
                        again.answers.insert(*ask, got.clone());
                    }
                    Kept::Call(request, scope) => {
                        if call_once(&mut again, *ask, request, scope, pace, &mut call) {
                            break;
                        }
                    }
                }
            }
            let stopped = again.stopped.is_some();
            more.push(again);
            if stopped {
                break;
            }
        }
    }
    Ok((first, more))
}

/// The file `report` writes: the qualification report unchanged under `report`, the case ids
/// by case number, the seconds of each call in the order of the report's lines (`null` for a
/// call not made), and the stop code. Ids, numbers and fixed codes only.
pub fn case_report_value(
    report: &crate::qualify::Report,
    set: &EvalSet,
    versions: &[ContractVersion],
    run: &CaseRun,
) -> Value {
    let seconds = crate::qualify::plan(set, versions)
        .iter()
        .map(|ask| run.seconds.get(ask).map_or(Value::Null, |s| crate::util::float((s * 1000.0).round() / 1000.0)))
        .collect();
    crate::util::obj([
        ("schema", Value::from(CASE_REPORT_SCHEMA)),
        ("fixture_set_sha256", Value::from(set.digest.as_str())),
        ("verdict_versions", Value::Array(versions.iter().map(|v| Value::from(v.number())).collect())),
        ("case_ids", crate::util::str_array(set.cases.iter().map(|c| c.id.clone()))),
        ("call_seconds", Value::Array(seconds)),
        ("stopped", run.stopped.map_or(Value::Null, Value::from)),
        ("report", report.to_value()),
    ])
}

/// The report file with the member `repeat` ([`super::repeat`]) added, when the run was asked
/// more than once.
fn with_repeat(mut value: Value, repeat: Option<&super::repeat::RepeatSummary>) -> Value {
    if let (Some(summary), Value::Object(map)) = (repeat, &mut value) {
        map.insert("repeat".into(), summary.to_value());
    }
    value
}

/// The summary of the later passes of a run asked `times` times, or `None` for one pass.
fn repeat_summary(
    set: &EvalSet,
    versions: &[ContractVersion],
    times: usize,
    first: &CaseRun,
    more: &[CaseRun],
) -> AiResult<Option<super::repeat::RepeatSummary>> {
    if times <= 1 {
        return Ok(None);
    }
    let passes: Vec<&CaseRun> = std::iter::once(first).chain(more).collect();
    Ok(Some(super::repeat::summarize(set, versions, times, &passes)?))
}

/// The report file with its `stopped` member set to the code that stopped the run in whatever
/// pass, when the run was given a way to give way ([`GiveWay::is_set`]). Without one the member
/// is as it always was: the first pass's stop only (a stop in a later pass shows in `repeat`).
fn with_stop(mut value: Value, give_way: &GiveWay, stopped: Option<&'static str>) -> Value {
    if let (true, Some(code), Value::Object(map)) = (give_way.is_set(), stopped, &mut value) {
        map.insert("stopped".into(), Value::from(code));
    }
    value
}

/// The report file with the member `instruction_version` when the requests carried another
/// version than 1; a version 1 report is what it always was.
fn with_instruction_version(mut value: Value, version: crate::evidence_v2::InstructionVersion) -> Value {
    if let (Some(member), Value::Object(map)) = (version.request_member(), &mut value) {
        map.insert("instruction_version".into(), member);
    }
    value
}

/// The text's first line for a report of another instruction version than 1; none for 1.
fn instruction_line(version: crate::evidence_v2::InstructionVersion) -> String {
    match version.request_member() {
        Some(_) => format!("instruction_version={}\n", version.number()),
        None => String::new(),
    }
}

/// The code that stopped a run, in whatever pass, and the calls and seconds of every pass.
fn run_totals(first: &CaseRun, more: &[CaseRun]) -> (Option<&'static str>, usize, f64) {
    let all = || std::iter::once(first).chain(more);
    (all().find_map(|r| r.stopped), all().map(|r| r.seconds.len()).sum(), all().flat_map(|r| r.seconds.values()).sum())
}

/// `report`, and with `experiment` an instruction experiment ([`super::experiment`]): the set
/// and the instruction file are checked and read once, before the model configuration is read
/// or any model is contacted. With `repeat` above 1 every call is asked that many times
/// ([`ask_cases_repeated`]).
#[allow(clippy::too_many_arguments)]
fn case_report(
    fixtures: &std::path::Path,
    models: &std::path::Path,
    profile: &str,
    ssh_gate: Option<&std::path::Path>,
    out: &std::path::Path,
    versions: &[ContractVersion],
    mut gate: Option<permit::PermitGate>,
    experiment: Option<&std::path::Path>,
    repeat: usize,
    options: &ReportOptions,
) -> AiResult<String> {
    ensure((1..=super::repeat::MAX_REPEAT).contains(&repeat), "usage")?;
    ensure(!out.exists(), "eval_report_exists")?;
    let thinking = options.thinking_tokens;
    if let Some(tokens) = thinking {
        ensure((super::experiment::MIN_THINKING_TOKENS..=super::experiment::MAX_THINKING_TOKENS).contains(&tokens), "usage")?;
    }
    let chosen = options.instruction;
    ensure(chosen == crate::evidence_v2::InstructionVersion::V1 || (experiment.is_none() && thinking.is_none()), "usage")?;
    ensure(
        chosen == crate::evidence_v2::InstructionVersion::V1 || versions == [ContractVersion::V2],
        "instruction_version_needs_verdict_v2",
    )?;
    // Another instruction version is a different request for every case: a different request
    // shape and fixture set id, never the version 1 receipt.
    let set = read_set(fixtures)?.with_instruction(chosen)?;
    let instruction = match (experiment, thinking) {
        (None, None) => None,
        (path, _) => {
            super::experiment::check_versions(versions)?;
            super::experiment::check_set(&set)?;
            Some(match path {
                Some(path) => super::experiment::Instruction::read(path)?,
                None => super::experiment::Instruction::built_in(),
            })
        }
    };
    let config = crate::profiles::Config::load(models)?;
    let profile = config.profile(profile).ok_or(AiError::rejected("unknown_model_profile"))?.clone();
    // A thinking experiment: an HTTP profile with room for the thinking, decided before anything
    // else about the profile and before any contact.
    let guard = match thinking {
        Some(tokens) => super::experiment::thinking_guard(&profile, tokens)?,
        None => profile.guard(),
    };
    // As `run`: a profile that can reach the shared model host needs a permit, decided before a
    // connection file is read or a client is made.
    ensure(gate.is_some() || !permit::needs_permit(&profile), "model_permit_required")?;
    let connection = match ssh_gate {
        Some(path) => Some(crate::inference::ssh_process::GateConnection::load(path)?),
        None => None,
    };
    let mut model = crate::inference::router::OneModel::new(&profile, connection)?;
    let call = |request: &[u8], scope: &crate::verdict::VerdictScope| match thinking {
        None => model.review_validated(request, scope),
        Some(tokens) => model.review_validated_thinking(request, scope, tokens),
    };
    let repeat_line = |summary: &Option<super::repeat::RepeatSummary>| summary.as_ref().map(|s| s.text_line() + "\n").unwrap_or_default();
    let clock = instant_clock();
    let give_way = &options.give_way;
    let mut pace = Pace { gate: gate.as_mut(), now: &permit::real_now, sleep: &permit::real_sleep, clock: &clock, give_way };
    let Some(instruction) = instruction else {
        let (run, more) = ask_cases_paced(&set, versions, &guard, repeat, &mut pace, call)?;
        let report = crate::qualify::report(&profile, &set, versions, &run.answers)?;
        let summary = repeat_summary(&set, versions, repeat, &run, &more)?;
        let (stopped, calls, total) = run_totals(&run, &more);
        let value = with_instruction_version(
            with_stop(with_repeat(case_report_value(&report, &set, versions, &run), summary.as_ref()), give_way, stopped),
            chosen,
        );
        spud_store::fs::write_private_file_atomic(out, crate::util::canonical(&value).as_bytes())?;
        if let Some(code) = stopped {
            return Err(AiError::rejected(code));
        }
        return Ok(format!("{}{}{}calls={calls} seconds={total:.1}", instruction_line(chosen), report.render_text(), repeat_line(&summary)));
    };
    let (experiment, more) = run_experiment_paced(&set, &instruction, &guard, repeat, &mut pace, call)?;
    let mut report = crate::qualify::report(&profile, &set, versions, &experiment.run.answers)?;
    // Never a qualification id: an experiment's report names its own set.
    report.fixture_set = super::experiment::experiment_set_id_with(&set, versions, &instruction, thinking);
    let summary = repeat_summary(&set, versions, repeat, &experiment.run, &more)?;
    let (stopped, calls, total) = run_totals(&experiment.run, &more);
    let value = with_stop(
        with_repeat(experiment_report_value_with(&report, &set, &experiment, &instruction, thinking), summary.as_ref()),
        give_way,
        stopped,
    );
    spud_store::fs::write_private_file_atomic(out, crate::util::canonical(&value).as_bytes())?;
    if let Some(code) = stopped {
        return Err(AiError::rejected(code));
    }
    Ok(format!(
        "{}\n{}{}calls={calls} seconds={total:.1}",
        super::experiment::header_line_with(&instruction, thinking),
        report.render_text(),
        repeat_line(&summary)
    ))
}

/// What an instruction experiment's calls got, and how many cases fitting changed or could not
/// fit.
#[derive(Debug, Default)]
pub(crate) struct ExperimentRun {
    pub(crate) run: CaseRun,
    pub(crate) shortened: usize,
    pub(crate) not_fitted: usize,
}

/// Ask every case of an evidence version 2 set once in verdict version 2, in the order of
/// [`ask_cases`], with `instruction` in each request, each document fitted to `guard` with it
/// ([`super::experiment::request`]). A document that does not fit is answered with its code and
/// no call; the run goes on. Crate-private; the command itself uses
/// [`run_experiment_paced`], whose first pass this is.
#[cfg(test)]
pub(crate) fn run_experiment(
    set: &EvalSet,
    instruction: &super::experiment::Instruction,
    guard: &crate::budget::PromptGuard<'_>,
    gate: Option<&mut permit::PermitGate>,
    now: &dyn Fn() -> f64,
    sleep: &dyn Fn(f64),
    call: impl FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
) -> AiResult<ExperimentRun> {
    Ok(run_experiment_repeated(set, instruction, guard, 1, gate, now, sleep, call)?.0)
}

/// [`run_experiment`] in `passes` passes (`report --experiment-instruction ... --repeat N`): each
/// document is fitted once, in the first pass (so the counts of shortened and unfitted cases are
/// the first pass's), and the same request is asked in every pass. Gives the first pass and the
/// later ones. Its calls are timed by [`std::time::Instant`] and it never gives way
/// ([`GiveWay::default`]).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_experiment_repeated(
    set: &EvalSet,
    instruction: &super::experiment::Instruction,
    guard: &crate::budget::PromptGuard<'_>,
    passes: usize,
    gate: Option<&mut permit::PermitGate>,
    now: &dyn Fn() -> f64,
    sleep: &dyn Fn(f64),
    call: impl FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
) -> AiResult<(ExperimentRun, Vec<CaseRun>)> {
    let clock = instant_clock();
    let give_way = GiveWay::default();
    let mut pace = Pace { gate, now, sleep, clock: &clock, give_way: &give_way };
    run_experiment_paced(set, instruction, guard, passes, &mut pace, call)
}

/// [`run_experiment_repeated`] with its clocks, gate and limits in `pace`, as
/// [`ask_cases_paced`].
pub(crate) fn run_experiment_paced(
    set: &EvalSet,
    instruction: &super::experiment::Instruction,
    guard: &crate::budget::PromptGuard<'_>,
    passes: usize,
    pace: &mut Pace<'_, '_>,
    call: impl FnMut(&[u8], &crate::verdict::VerdictScope) -> AiResult<crate::verdict_v2::AnyVerdict>,
) -> AiResult<(ExperimentRun, Vec<CaseRun>)> {
    super::experiment::check_set(set)?;
    let (mut shortened, mut not_fitted) = (0usize, 0usize);
    let build = |case: &super::EvalCase, version: ContractVersion| -> AiResult<Built> {
        super::experiment::check_versions(&[version])?;
        Ok(match super::experiment::request(case, instruction, guard) {
            Ok((request, scope, changed)) => {
                shortened += usize::from(changed);
                Ok((request, scope))
            }
            Err(code) => {
                not_fitted += 1;
                Err(code)
            }
        })
    };
    let (run, more) = ask_planned(set, &[ContractVersion::V2], passes, pace, build, call)?;
    Ok((ExperimentRun { run, shortened, not_fitted }, more))
}

/// The file an experiment's `report` writes: [`case_report_value`] and the member `experiment`
/// ([`super::experiment::report_member`]).
#[cfg(test)]
pub(crate) fn experiment_report_value(
    report: &crate::qualify::Report,
    set: &EvalSet,
    experiment: &ExperimentRun,
    instruction: &super::experiment::Instruction,
) -> Value {
    experiment_report_value_with(report, set, experiment, instruction, None)
}

/// [`experiment_report_value`] of a thinking experiment ([`super::experiment::report_member_with`]).
pub(crate) fn experiment_report_value_with(
    report: &crate::qualify::Report,
    set: &EvalSet,
    experiment: &ExperimentRun,
    instruction: &super::experiment::Instruction,
    thinking_tokens: Option<u32>,
) -> Value {
    let mut value = case_report_value(report, set, &[ContractVersion::V2], &experiment.run);
    if let Value::Object(map) = &mut value {
        map.insert(
            "experiment".into(),
            super::experiment::report_member_with(instruction, experiment.shortened, experiment.not_fitted, thinking_tokens),
        );
    }
    value
}

fn run(
    fixtures: &std::path::Path,
    models: &std::path::Path,
    profile: &str,
    ssh_gate: Option<&std::path::Path>,
    out: &std::path::Path,
    mut gate: Option<permit::PermitGate>,
) -> AiResult<String> {
    ensure(!out.exists(), "eval_report_exists")?;
    let set = read_set(fixtures)?;
    let config = crate::profiles::Config::load(models)?;
    let profile = config.profile(profile).ok_or(AiError::rejected("unknown_model_profile"))?.clone();
    // A profile that can reach the shared model host is never run without a permit, and this is
    // decided before a connection file is read or a client is made.
    ensure(gate.is_some() || !permit::needs_permit(&profile), "model_permit_required")?;
    let connection = match ssh_gate {
        Some(path) => Some(crate::inference::ssh_process::GateConnection::load(path)?),
        None => None,
    };
    let mut model = crate::inference::router::OneModel::new(&profile, connection)?;
    let results = match gate.as_mut() {
        None => compare_with_guard(&set, &profile.guard(), |request, scope| model.review(request, scope))?,
        Some(gate) => permit::compare_permitted_with_guard(&set, &profile.guard(), gate, &permit::real_now, &permit::real_sleep, |request, scope| {
            model.review(request, scope)
        })?,
    };
    let report = with_profile(score(&set, &results, &MEMBER_BOUNDS)?, &profile)?;
    spud_store::fs::write_private_file_atomic(out, crate::util::canonical(&report).as_bytes())?;
    Ok(summary(&report))
}

/// The profile id and its hash (all inference settings), so a report names what it measured.
pub fn with_profile(report: Value, profile: &crate::profiles::Profile) -> AiResult<Value> {
    let mut map = report.as_object().cloned().ok_or(AiError::rejected("invalid_report"))?;
    map.insert("profile".into(), Value::from(profile.id.as_str()));
    map.insert("profile_sha256".into(), Value::from(profile.hash()?));
    Ok(Value::Object(map))
}

/// The terminal line for a report: fixed codes and the two verdicts.
pub fn summary(report: &Value) -> String {
    let flag = |k: &str| report.get(k).and_then(Value::as_bool).unwrap_or(false);
    let listed = |k: &str, pick: &dyn Fn(&Value) -> bool| -> String {
        report
            .get(k)
            .and_then(Value::as_object)
            .map(|m| m.iter().filter(|(_, v)| pick(v)).map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(","))
            .unwrap_or_default()
    };
    let failed = |v: &Value| v.as_bool() == Some(false);
    let not_run = |v: &Value| v.as_str() == Some(super::NOT_RUN);
    let mut line = format!(
        "rg3_passed={} members_usable_for_decisions={} rg3_failed=[{}] member_failed=[{}]",
        flag("rg3_passed"),
        flag("members_usable_for_decisions"),
        listed("rg3_checks", &failed),
        listed("member_checks", &failed),
    );
    // Checks that did not run are named apart, never as passed or failed.
    let skipped = listed("rg3_checks", &not_run);
    if !skipped.is_empty() {
        line.push_str(&format!(" rg3_not_run=[{skipped}]"));
    }
    line
}

/// Entry point for the binary.
pub fn main(args: &[String]) -> AiResult<String> {
    execute(&parse_args(args)?)
}

#[cfg(test)]
mod tests;

/// The model permit, for a run that could reach the shared model host.
///
/// This is the smallest faithful copy of the manager's check, `rust/crates/spudd/src/model_permit.rs`
/// (same schema, same file rules, same refusal codes, same default freshness and quiet time). This
/// crate cannot depend on `spudd`, so the two must change together. The file is read fresh before
/// every call, so a permit that goes away stops the next call.
pub mod permit {
    use super::{AiError, AiResult, EvalSet, compare_with_guard};
    use crate::verdict_eval::CaseResult;
    use crate::verdict::VerdictScope;
    use std::cell::Cell;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    /// The permit's schema name.
    pub const PERMIT_SCHEMA: &str = "spudguard.model-permit.v1";
    /// Largest permit file read.
    pub const MAX_PERMIT_BYTES: u64 = 512;
    /// How far in the future a time may be, for clock skew.
    pub const FUTURE_SLACK_SECONDS: f64 = 60.0;
    /// How recently the file must have been written, by default.
    pub const DEFAULT_MAX_AGE_SECONDS: u64 = 180;
    /// How long the host must have been quiet, by default.
    pub const DEFAULT_QUIET_SECONDS: u64 = 180;
    /// The least time between two calls: 20 an hour.
    pub const MIN_SPACING_SECONDS: u64 = 180;
    /// The most a caller may ask for between two calls.
    pub const MAX_SPACING_SECONDS: u64 = 86_400;

    /// Where the permit is and what it must say.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PermitSettings {
        pub path: PathBuf,
        pub max_age_seconds: u64,
        pub quiet_seconds: u64,
    }

    /// Whether a run of this profile needs a permit: true for an SSH gate and for every HTTP
    /// endpoint that is not a loopback address, and for anything that cannot be read as either.
    pub fn needs_permit(profile: &crate::profiles::Profile) -> bool {
        match profile.transport {
            crate::profiles::Transport::SshGate => true,
            crate::profiles::Transport::Http => {
                let loopback = profile
                    .endpoint
                    .as_deref()
                    .and_then(|text| reqwest::Url::parse(text).ok())
                    .and_then(|url| url.host_str().and_then(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok()))
                    .is_some_and(|ip| ip.is_loopback());
                !loopback
            }
        }
    }

    /// `None` when the permit is granted; otherwise the refusal's code.
    pub fn check(settings: &PermitSettings, now: f64) -> Option<&'static str> {
        check_as(settings, now, effective_uid())
    }

    fn effective_uid() -> u32 {
        // The effective owner of a file this process just created.
        std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(u32::MAX)
    }

    /// [`check`] as account `me`. Root's files are always accepted as owner.
    pub fn check_as(settings: &PermitSettings, now: f64, me: u32) -> Option<&'static str> {
        let meta = match std::fs::symlink_metadata(&settings.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some("permit_missing"),
            Err(_) => return Some("permit_unreadable"),
        };
        if !meta.file_type().is_file() {
            return Some("permit_not_regular_file");
        }
        let written = meta.mtime() as f64 + f64::from(u32::try_from(meta.mtime_nsec()).unwrap_or(0)) / 1e9;
        let age = now - written;
        if meta.uid() != 0 && meta.uid() != me {
            return Some("permit_wrong_owner");
        }
        if meta.mode() & 0o022 != 0 {
            return Some("permit_writable_by_others");
        }
        if meta.len() > MAX_PERMIT_BYTES {
            return Some("permit_too_large");
        }
        if age < -FUTURE_SLACK_SECONDS {
            return Some("permit_from_the_future");
        }
        if age > settings.max_age_seconds as f64 {
            return Some("permit_old");
        }
        let Ok(file) = std::fs::File::open(&settings.path) else { return Some("permit_unreadable") };
        // The file opened must be the one looked at: a swap between the two is refused.
        match file.metadata() {
            Ok(opened) if opened.dev() == meta.dev() && opened.ino() == meta.ino() && opened.file_type().is_file() => {}
            _ => return Some("permit_unreadable"),
        }
        let mut bytes = Vec::new();
        if file.take(MAX_PERMIT_BYTES + 1).read_to_end(&mut bytes).is_err() {
            return Some("permit_unreadable");
        }
        if bytes.len() as u64 > MAX_PERMIT_BYTES {
            return Some("permit_too_large");
        }
        match parse(&bytes) {
            Err(reason) => Some(reason),
            Ok(None) => Some("permit_busy"),
            Ok(Some(since)) => {
                let quiet_for = now - since as f64;
                if quiet_for < -FUTURE_SLACK_SECONDS {
                    Some("permit_invalid")
                } else if quiet_for < settings.quiet_seconds as f64 {
                    Some("permit_not_quiet_long_enough")
                } else {
                    None
                }
            }
        }
    }

    /// Read the permit's text strictly. `Ok(Some(since))` for quiet, `Ok(None)` for busy.
    pub fn parse(bytes: &[u8]) -> Result<Option<i64>, &'static str> {
        use spud_proto::Value;
        let limits = spud_proto::strict::Limits::with_max_bytes(MAX_PERMIT_BYTES as usize);
        let Ok(Value::Object(map)) = spud_proto::strict::parse(bytes, &limits) else { return Err("permit_invalid") };
        if map.len() != 3 || map.get("schema").and_then(Value::as_str) != Some(PERMIT_SCHEMA) {
            return Err("permit_invalid");
        }
        match (map.get("state").and_then(Value::as_str), map.get("quiet_since")) {
            (Some("busy"), Some(Value::Null)) => Ok(None),
            (Some("quiet"), Some(since)) => match since.as_i64() {
                Some(s) if s >= 0 && since.as_u64().is_some() => Ok(Some(s)),
                _ => Err("permit_invalid"),
            },
            _ => Err("permit_invalid"),
        }
    }

    /// Admits calls one at a time: the permit is checked immediately before each, and two calls
    /// are never closer than the spacing. After the first refusal every later call is refused
    /// with the same code, without another look.
    pub struct PermitGate {
        settings: PermitSettings,
        spacing_seconds: f64,
        last_call: Option<f64>,
        stopped: Option<&'static str>,
    }

    impl PermitGate {
        /// `spacing_seconds` below [`MIN_SPACING_SECONDS`] is raised to it.
        pub fn new(settings: PermitSettings, spacing_seconds: u64) -> Self {
            Self {
                settings,
                spacing_seconds: spacing_seconds.max(MIN_SPACING_SECONDS) as f64,
                last_call: None,
                stopped: None,
            }
        }
        /// The code the run stopped with, if it has.
        pub fn stopped(&self) -> Option<&'static str> {
            self.stopped
        }
        /// Wait out the spacing (with `sleep`), then look at the permit. `Ok` means one call may
        /// be made now.
        pub fn before_call(&mut self, now: &dyn Fn() -> f64, sleep: &dyn Fn(f64)) -> Result<(), &'static str> {
            if let Some(code) = self.stopped {
                return Err(code);
            }
            if let Some(last) = self.last_call {
                let wait = last + self.spacing_seconds - now();
                if wait > 0.0 {
                    sleep(wait);
                }
            }
            let at = now();
            if let Some(code) = check(&self.settings, at) {
                self.stopped = Some(code);
                return Err(code);
            }
            self.last_call = Some(at);
            Ok(())
        }
    }

    /// The seconds since the epoch.
    pub fn real_now() -> f64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
    }

    /// Sleep this many seconds.
    pub fn real_sleep(seconds: f64) {
        std::thread::sleep(std::time::Duration::from_secs_f64(seconds.clamp(0.0, MAX_SPACING_SECONDS as f64)));
    }

    /// [`crate::verdict_eval::compare`] with every call admitted by `gate`. The first refusal ends the run with its
    /// code: no call is made after it and no results are returned.
    pub fn compare_permitted(
        set: &EvalSet,
        gate: &mut PermitGate,
        now: &dyn Fn() -> f64,
        sleep: &dyn Fn(f64),
        call: impl FnMut(&[u8], &VerdictScope) -> AiResult<Vec<u8>>,
    ) -> AiResult<Vec<CaseResult>> {
        compare_permitted_with_guard(set, &crate::budget::DEFAULT_GUARD, gate, now, sleep, call)
    }

    pub(super) fn compare_permitted_with_guard(
        set: &EvalSet,
        guard: &crate::budget::PromptGuard<'_>,
        gate: &mut PermitGate,
        now: &dyn Fn() -> f64,
        sleep: &dyn Fn(f64),
        mut call: impl FnMut(&[u8], &VerdictScope) -> AiResult<Vec<u8>>,
    ) -> AiResult<Vec<CaseResult>> {
        let gate = std::cell::RefCell::new(gate);
        let refused: Cell<Option<&'static str>> = Cell::new(None);
        let results = compare_with_guard(set, guard, |request, scope| {
            if let Some(code) = refused.get() {
                return Err(AiError::rejected(code));
            }
            let admitted = gate.borrow_mut().before_call(now, sleep);
            match admitted {
                Ok(()) => call(request, scope),
                Err(code) => {
                    refused.set(Some(code));
                    Err(AiError::rejected(code))
                }
            }
        })?;
        match refused.get() {
            Some(code) => Err(AiError::rejected(code)),
            None => Ok(results),
        }
    }
}
