//! An instruction experiment: `sg-verdict-eval report --experiment-instruction FILE`.
//!
//! The run is a normal `report` run of an evidence version 2 set in verdict version 2, with one
//! difference: the request's `instruction` is the file's text in place of
//! [`crate::evidence_v2::REVIEW_INSTRUCTION_EV2`]. The fitting step measures with that text
//! ([`crate::evidence_v2::fit_with`]), so a longer text leaves less room and the normal
//! shortening, in its normal order, may start earlier. Everything else is what a report run
//! sends and checks: the evidence document of the case, the system line, the answer format, the
//! validator, the judge, one call per case and no retry.
//!
//! **An experiment is never a qualification.** Its fixture set ([`experiment_set_id`]) starts
//! with [`EXPERIMENT_SET_PREFIX`], which no receipt lookup and no manager start accepts. Its
//! numbers are never carried into a statement about a deployed build. An instruction that did
//! well here still goes through a normal measured change of the built-in instruction before any
//! manager sends it.
//!
//! **A thinking experiment** (`report --experiment-thinking TOKENS`, with or without an
//! instruction file) asks the same requests with thinking switched on and `TOKENS` more room
//! for the completion ([`crate::inference::gate_request::thinking_payload`]), each document
//! fitted to the smaller room that leaves ([`thinking_guard`]). Without a file the instruction is
//! the built-in one ([`Instruction::built_in`]). Its fixture set and its report member name the
//! budget ([`experiment_set_id_with`], [`report_member_with`]); an instruction experiment without
//! thinking is named and described as it always was. HTTP profiles only.
//!
//! Everything here is crate-private: the manager crate cannot call it, and nothing the manager
//! or `spudd qualify-model` calls takes an instruction or sends a thinking request.

use super::{EvalCase, EvalSet, ShownEvidence};
use crate::error::{AiError, AiResult, ensure};
use crate::evidence_v2::EvidenceVersion;
use crate::util::{digest, obj};
use crate::verdict::VerdictScope;
use spud_proto::Value;
use spud_proto::types::verdict::ContractVersion;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

/// Largest instruction file read, in bytes.
pub(crate) const MAX_INSTRUCTION_FILE_BYTES: u64 = 16_384;
/// The start of an experiment's fixture set. Never a qualification id.
pub(crate) const EXPERIMENT_SET_PREFIX: &str = "experiment-";
/// Schema named inside an experiment's fixture set digest.
pub(crate) const EXPERIMENT_SET_SCHEMA: &str = "spudguard.instruction-experiment.v1";

/// The smallest thinking budget a thinking experiment takes (`--experiment-thinking`).
pub(crate) const MIN_THINKING_TOKENS: u32 = 64;
/// The largest thinking budget a thinking experiment takes.
pub(crate) const MAX_THINKING_TOKENS: u32 = 8192;
/// The fewest prompt tokens a thinking experiment's profile must leave, with the thinking
/// budget added to its completion budget: the floor every profile keeps
/// ([`crate::profiles::Profile::validate`]).
pub(crate) const MIN_PROMPT_TOKENS: usize = 128;

/// An instruction text read from a file and checked, or the built-in one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Instruction {
    text: String,
    sha256: String,
    built_in: bool,
}

impl Instruction {
    /// Check the bytes of an instruction file: valid UTF-8, no control character but a line
    /// feed, not empty. One trailing line feed is dropped. The digest is of the text used.
    pub(crate) fn parse(bytes: &[u8]) -> AiResult<Self> {
        ensure(bytes.len() as u64 <= MAX_INSTRUCTION_FILE_BYTES, "experiment_instruction_too_large")?;
        let text = std::str::from_utf8(bytes).map_err(|_| AiError::rejected("experiment_instruction_not_utf8"))?;
        let text = text.strip_suffix('\n').unwrap_or(text);
        ensure(!text.trim().is_empty(), "experiment_instruction_empty")?;
        ensure(!text.chars().any(|c| c.is_control() && c != '\n'), "experiment_instruction_control_character")?;
        Ok(Self { text: text.to_owned(), sha256: crate::util::sha256_hex(text.as_bytes()), built_in: false })
    }

    /// The built-in instruction, version 1 ([`crate::evidence_v2::REVIEW_INSTRUCTION_EV2`]), for a thinking
    /// experiment without an instruction file.
    pub(crate) fn built_in() -> Self {
        let text = crate::evidence_v2::REVIEW_INSTRUCTION_EV2;
        Self { text: text.to_owned(), sha256: crate::util::sha256_hex(text.as_bytes()), built_in: true }
    }

    /// Read and check an instruction file once: a regular file (not a link), at most
    /// [`MAX_INSTRUCTION_FILE_BYTES`].
    pub(crate) fn read(path: &std::path::Path) -> AiResult<Self> {
        let meta = std::fs::symlink_metadata(path).map_err(|_| AiError::rejected("experiment_instruction_unreadable"))?;
        ensure(meta.file_type().is_file(), "experiment_instruction_not_regular_file")?;
        ensure(meta.len() <= MAX_INSTRUCTION_FILE_BYTES, "experiment_instruction_too_large")?;
        let file = std::fs::File::open(path).map_err(|_| AiError::rejected("experiment_instruction_unreadable"))?;
        // The file opened must be the one looked at.
        let opened = file.metadata().map_err(|_| AiError::rejected("experiment_instruction_unreadable"))?;
        ensure(opened.file_type().is_file() && opened.dev() == meta.dev() && opened.ino() == meta.ino(), "experiment_instruction_unreadable")?;
        let mut bytes = Vec::new();
        file.take(MAX_INSTRUCTION_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| AiError::rejected("experiment_instruction_unreadable"))?;
        Self::parse(&bytes)
    }

    /// The text put in the request.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }
    /// SHA-256 of [`Instruction::text`], lowercase hex.
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }
    /// Bytes of [`Instruction::text`].
    pub(crate) fn bytes(&self) -> usize {
        self.text.len()
    }
    /// `built_in` for the built-in text, `file` for a file's.
    pub(crate) fn source(&self) -> &'static str {
        if self.built_in { "built_in" } else { "file" }
    }
}

/// The guard a thinking experiment fits each document to: the profile's, with the completion
/// budget raised to `output_tokens + thinking_tokens`, so each document gets the room that is
/// left (the context, less that, less the usual reserve). Refused before any contact: a budget
/// out of range (`usage`), a profile that is not HTTP (`experiment_thinking_needs_http`: the SSH
/// gate builds its own request on the far side), or a context that would leave fewer than
/// [`MIN_PROMPT_TOKENS`] prompt tokens (`experiment_thinking_over_context`).
pub(crate) fn thinking_guard(profile: &crate::profiles::Profile, thinking_tokens: u32) -> AiResult<crate::budget::PromptGuard<'static>> {
    ensure((MIN_THINKING_TOKENS..=MAX_THINKING_TOKENS).contains(&thinking_tokens), "usage")?;
    ensure(profile.transport == crate::profiles::Transport::Http, "experiment_thinking_needs_http")?;
    let mut budget = profile.budget();
    budget.max_completion_tokens = budget.max_completion_tokens.saturating_add(thinking_tokens);
    ensure(budget.prompt_tokens_available() >= MIN_PROMPT_TOKENS, "experiment_thinking_over_context")?;
    Ok(crate::budget::PromptGuard::http(&crate::budget::CHAR_ESTIMATE, budget))
}

/// The versions an experiment asks: verdict version 2 alone (`experiment_needs_verdict_v2`).
pub(crate) fn check_versions(versions: &[ContractVersion]) -> AiResult<()> {
    ensure(versions == [ContractVersion::V2], "experiment_needs_verdict_v2")
}

/// The set an experiment runs on: evidence version 2 (`experiment_needs_evidence_v2`).
pub(crate) fn check_set(set: &EvalSet) -> AiResult<()> {
    ensure(set.evidence_version == EvidenceVersion::V2, "experiment_needs_evidence_v2")
}

/// The fixture set an experiment's report names in place of a qualification id:
/// [`EXPERIMENT_SET_PREFIX`] and a digest of the set file's digest, the versions asked and the
/// instruction's digest. Two texts or two sets give two ids. It never has the form of a
/// qualification id ([`crate::qualify::set_evidence_version`] gives `None` for it).
#[cfg(test)]
pub(crate) fn experiment_set_id(set: &EvalSet, versions: &[ContractVersion], instruction: &Instruction) -> String {
    experiment_set_id_with(set, versions, instruction, None)
}

/// [`experiment_set_id`] of a thinking experiment: with `thinking_tokens` the digest names the
/// budget too, so two budgets, and thinking on and off, give two ids. With `None` it is
/// [`experiment_set_id`], byte for byte.
pub(crate) fn experiment_set_id_with(
    set: &EvalSet,
    versions: &[ContractVersion],
    instruction: &Instruction,
    thinking_tokens: Option<u32>,
) -> String {
    let mut named = obj([
        ("schema", Value::from(EXPERIMENT_SET_SCHEMA)),
        ("eval_set_sha256", Value::from(set.digest.as_str())),
        ("evidence_version", Value::from(set.evidence_version.number())),
        ("verdict_versions", Value::Array(versions.iter().map(|v| Value::from(v.number())).collect())),
        ("instruction_sha256", Value::from(instruction.sha256())),
        ("layout_version", Value::from(crate::qualify::REQUEST_LAYOUT_VERSION)),
    ]);
    if let (Some(tokens), Value::Object(map)) = (thinking_tokens, &mut named) {
        map.insert("thinking_tokens".into(), Value::from(tokens));
    }
    format!("{EXPERIMENT_SET_PREFIX}{}", digest(&named))
}

/// The request of one case with the experiment's instruction, fitted to `guard` as the manager
/// fits a document ([`crate::evidence_v2::fit_with`]), its citation scope, and whether fitting
/// changed the document. A document that does not fit is `evidence_over_budget`, the manager's
/// code; the caller records it as that case's answer and makes no call.
pub(crate) fn request(
    case: &EvalCase,
    instruction: &Instruction,
    guard: &crate::budget::PromptGuard<'_>,
) -> AiResult<(Vec<u8>, VerdictScope, bool)> {
    let ShownEvidence::V2(doc) = &case.evidence else { return Err(AiError::rejected("experiment_needs_evidence_v2")) };
    let fitted = crate::evidence_v2::fit_with(instruction.text(), doc, guard)?;
    let shortened = fitted.evidence.data() != doc.data();
    Ok((fitted.request, fitted.scope.scope, shortened))
}

/// What an experiment run adds to the file `report` writes, under `experiment`.
#[cfg(test)]
pub(crate) fn report_member(instruction: &Instruction, shortened: usize, not_asked: usize) -> Value {
    report_member_with(instruction, shortened, not_asked, None)
}

/// [`report_member`] of a thinking experiment: with `thinking_tokens` it adds `thinking_tokens`
/// and `instruction_source` (`built_in` or `file`); `instruction_sha256` and `instruction_bytes`
/// then describe the text used, the built-in one too. With `None` it is [`report_member`].
pub(crate) fn report_member_with(instruction: &Instruction, shortened: usize, not_asked: usize, thinking_tokens: Option<u32>) -> Value {
    let mut member = obj([
        ("instruction_sha256", Value::from(instruction.sha256())),
        ("instruction_bytes", Value::from(instruction.bytes() as u64)),
        ("cases_shortened_to_fit", Value::from(shortened as u64)),
        ("cases_not_fitted", Value::from(not_asked as u64)),
        ("qualification", Value::Bool(false)),
    ]);
    if let (Some(tokens), Value::Object(map)) = (thinking_tokens, &mut member) {
        map.insert("thinking_tokens".into(), Value::from(tokens));
        map.insert("instruction_source".into(), Value::from(instruction.source()));
    }
    member
}

/// The first line of an experiment's text: what it is, the digest and the byte count.
#[cfg(test)]
pub(crate) fn header_line(instruction: &Instruction) -> String {
    header_line_with(instruction, None)
}

/// [`header_line`] of a thinking experiment: it names the thinking budget and the instruction's
/// source first. With `None` it is [`header_line`].
pub(crate) fn header_line_with(instruction: &Instruction, thinking_tokens: Option<u32>) -> String {
    let thinking = match thinking_tokens {
        Some(tokens) => format!("thinking_tokens={tokens} instruction={} ", instruction.source()),
        None => String::new(),
    };
    format!(
        "EXPERIMENT, NOT A QUALIFICATION: {thinking}instruction_sha256={} instruction_bytes={}",
        instruction.sha256(),
        instruction.bytes()
    )
}

#[cfg(test)]
mod tests;
