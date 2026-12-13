//! Bounded transport boundary. Deployment adapters must enforce their own deadline.
use crate::error::{AiResult, ensure};

pub const MAX_REQUEST_BYTES: usize = 48_000;
pub const MAX_RESPONSE_BYTES: usize = 128_000;

pub trait InferenceTransport {
    /// No request or response text may appear in transport errors or logs.
    fn exchange(&mut self, request: &[u8]) -> AiResult<Vec<u8>>;
    /// Scoped review allows configured routers to validate each fallback before accepting it.
    fn review(&mut self, request: &[u8], _scope: &crate::verdict::VerdictScope) -> AiResult<Vec<u8>> {
        ensure(request.len() <= MAX_REQUEST_BYTES, "inference_context_budget")?;
        let bytes = self.exchange(request)?;
        ensure(bytes.len() <= MAX_RESPONSE_BYTES, "inference_response_budget")?;
        Ok(bytes)
    }
    /// Fixed metadata label; never model text.
    fn adapter_name(&self) -> &'static str {
        "injected_offline_only"
    }
    /// Lease covers the entire bounded fallback sequence, including shadow calls.
    fn lease_seconds(&self) -> u32 {
        120
    }
    /// The model the server named for the last answer, where the transport gives one (HTTP:
    /// the response's `model`; the SSH gate: the profile id it echoed and was checked against).
    /// A record for each answer, not proof of the weights. `None` by default.
    fn served_model(&self) -> Option<String> {
        None
    }
}

pub fn exchange(transport: &mut dyn InferenceTransport, request: &[u8]) -> AiResult<Vec<u8>> {
    ensure(request.len() <= MAX_REQUEST_BYTES, "inference_context_budget")?;
    let response = transport.exchange(request)?;
    ensure(response.len() <= MAX_RESPONSE_BYTES, "inference_response_budget")?;
    Ok(response)
}
