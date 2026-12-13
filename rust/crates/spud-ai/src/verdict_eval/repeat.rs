//! `sg-verdict-eval report --repeat N`: how much a model's answers move between runs.
//!
//! A model asked the same case twice can give two different answers (it samples at a small
//! temperature with no fixed seed), so a difference of a few cases between two reports proves
//! nothing on its own (review 2026-11-27, M4). With `--repeat N` (2 to 5) the run asks every
//! planned call N times, one call each, in N passes over the whole plan, so the repeats of one
//! case are spread over the run rather than asked back to back. The first pass is the report as
//! it always was; this module adds, per planned call, how many of its asks passed and whether
//! every answer it got was the same code ([`crate::qualify::Got::code`]), and in the totals how
//! many calls got answers that differed and how many passed every time.
//!
//! A busy or rate-limited reply ends the run in whatever pass it comes: the passes before it are
//! whole, the pass it came in is partial, and each line says how many asks it got.

use crate::error::{AiError, AiResult};
use crate::qualify::{Got, plan, wrong};
use crate::util::obj;
use crate::verdict_eval::EvalSet;
use crate::verdict_eval::cli::CaseRun;
use spud_proto::Value;
use spud_proto::types::verdict::ContractVersion;

/// The most passes a report may ask for.
pub const MAX_REPEAT: usize = 5;

/// One planned call over every pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeatLine {
    /// Passes in which the call got an answer (a refusal code counts as an answer).
    pub asked: usize,
    /// Of those, how many were right.
    pub passed: usize,
    /// Every answer it got was the same code (true when it got fewer than two).
    pub same: bool,
}

/// What `--repeat` adds to a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepeatSummary {
    /// Passes asked for.
    pub times: usize,
    /// Passes that ran to the end of the plan.
    pub passes_complete: usize,
    /// One line per planned call, in the order of [`crate::qualify::plan`] (the report's order).
    pub lines: Vec<RepeatLine>,
    /// Calls whose answers were not all the same code.
    pub differed: usize,
    /// Calls answered right in every one of the `times` passes.
    pub passed_every_time: usize,
}

/// Sum up the passes of a run (the first pass first) of `set` in `versions`, asked `times` times.
pub fn summarize(set: &EvalSet, versions: &[ContractVersion], times: usize, passes: &[&CaseRun]) -> AiResult<RepeatSummary> {
    let mut lines = Vec::new();
    for ask in plan(set, versions) {
        let case = set.cases.get(ask.position).ok_or(AiError::rejected("invalid_qualification_set"))?;
        let got: Vec<&Got> = passes.iter().filter_map(|p| p.answers.get(&ask)).collect();
        let passed = got.iter().filter(|g| wrong(case, ask.version, g).is_none()).count();
        let same = got.windows(2).all(|w| matches!(w, [a, b] if a.code() == b.code()));
        lines.push(RepeatLine { asked: got.len(), passed, same });
    }
    Ok(RepeatSummary {
        times,
        passes_complete: passes.iter().filter(|p| p.stopped.is_none()).count(),
        differed: lines.iter().filter(|l| !l.same).count(),
        passed_every_time: lines.iter().filter(|l| l.asked == times && l.passed == times).count(),
        lines,
    })
}

impl RepeatSummary {
    /// The member `repeat` of the report file: numbers only.
    pub fn to_value(&self) -> Value {
        let number = |n: usize| Value::from(n as u64);
        let lines = self
            .lines
            .iter()
            .map(|l| obj([("asked", number(l.asked)), ("passed", number(l.passed)), ("same", Value::Bool(l.same))]))
            .collect();
        obj([
            ("times", number(self.times)),
            ("passes_complete", number(self.passes_complete)),
            ("lines", Value::Array(lines)),
            ("differed", number(self.differed)),
            ("passed_every_time", number(self.passed_every_time)),
        ])
    }

    /// The one line the terminal gets.
    pub fn text_line(&self) -> String {
        let n = self.lines.len();
        format!(
            "repeat {}: passes complete {} of {}; answers differed on {} of {}; passed every time {} of {}",
            self.times, self.passes_complete, self.times, self.differed, n, self.passed_every_time, n
        )
    }
}

#[cfg(test)]
pub(crate) mod tests;
