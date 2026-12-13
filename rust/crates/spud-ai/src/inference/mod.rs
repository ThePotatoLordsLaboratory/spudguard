//! Inference clients, routing, pacing and history (`ai::inference::*`).
//!
//! - [`transport`]: [`transport::InferenceTransport`] and the SSH forced-command
//!   transport (fixed `/usr/bin/ssh` argv, no shell, bounded output).
//! - [`ssh`]: the chat and d1 clients over the forced-command gate (`ssh_model.py`,
//!   `d1_triage.D1Client`).
//! - [`http`]: literal-local-IP llama.cpp HTTP client (`defense.LocalModel`), async.
//! - [`gate_request`]: the verdict review request as the gate puts it to its model server,
//!   built here for the HTTP path so both ask the same.
//! - [`router`]: model routing, durable pacing and fast-model cooldown (`model_router.py`).
//! - [`history`]: bounded inference metadata (`inference_history.py`).

pub mod gate_request;
pub mod history;
pub mod http;
pub mod router;
pub mod ssh;
pub mod ssh_process;
pub mod transport;

use crate::budget::Message;
use crate::error::AiResult;
use spud_proto::Value;

/// The admitted model labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ModelName {
    /// `defense-fast`
    Fast,
    /// `defense-security`
    Security,
    /// `defense-d1`
    D1,
}

impl ModelName {
    /// Wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            ModelName::Fast => crate::profiles::LEGACY_FAST,
            ModelName::Security => crate::profiles::LEGACY_INVESTIGATOR,
            ModelName::D1 => crate::profiles::LEGACY_SCREEN,
        }
    }

    /// Parse a wire label.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            crate::profiles::LEGACY_FAST => Some(ModelName::Fast),
            crate::profiles::LEGACY_INVESTIGATOR => Some(ModelName::Security),
            crate::profiles::LEGACY_SCREEN => Some(ModelName::D1),
            _ => None,
        }
    }
}

/// A chat model the investigator can call (Python `model.complete(messages)`).
///
/// Implementations return the parsed JSON reply. Errors carry fixed codes only;
/// never backend text, stderr, prompts or credentials.
pub trait ChatModel {
    /// Label recorded in results and routes.
    fn name(&self) -> &str;
    /// Per-call timeout in seconds (used to size leases).
    fn timeout_secs(&self) -> f64;
    /// Pacing overhead per call in seconds (`call_overhead_seconds`, 0..=30).
    fn call_overhead_secs(&self) -> f64 {
        0.0
    }
    /// One completion with the contract chosen from the conversation.
    fn complete(&mut self, messages: &[Message]) -> AiResult<Value>;
    /// Whether [`ChatModel::complete_report`] is a distinct report-only contract
    /// (Python `hasattr(model, 'complete_report')`; enables protected prefetch).
    fn supports_report(&self) -> bool {
        false
    }
    /// One completion constrained to the final report contract.
    fn complete_report(&mut self, messages: &[Message]) -> AiResult<Value> {
        self.complete(messages)
    }
}

impl<M: ChatModel + ?Sized> ChatModel for &mut M {
    fn name(&self) -> &str {
        (**self).name()
    }
    fn timeout_secs(&self) -> f64 {
        (**self).timeout_secs()
    }
    fn call_overhead_secs(&self) -> f64 {
        (**self).call_overhead_secs()
    }
    fn complete(&mut self, messages: &[Message]) -> AiResult<Value> {
        (**self).complete(messages)
    }
    fn supports_report(&self) -> bool {
        (**self).supports_report()
    }
    fn complete_report(&mut self, messages: &[Message]) -> AiResult<Value> {
        (**self).complete_report(messages)
    }
}
