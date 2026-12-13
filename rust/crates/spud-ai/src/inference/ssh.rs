//! Forced-command gate protocol over an injected bounded transport.
//! This crate never starts host SSH implicitly; integration supplies the adapter.
use super::transport::{InferenceTransport, exchange};
use super::{ChatModel, ModelName};
use crate::budget::{CHAR_ESTIMATE, Message, PromptGuard, Role, TokenBudget, messages_value};
use crate::error::{AiError, AiResult, ensure};
use crate::util::{canonical, obj};
use spud_proto::{Value, strict};

pub struct GateModel<T> {
    pub transport: T,
    pub model: ModelName,
}
pub(crate) const CONTRACT_UNSUPPORTED: &str = "inference_contract_unsupported";
fn gate_failure(reason: Option<&str>) -> &'static str {
    match reason {
        Some("busy") => "inference_busy",
        Some("rate_limit") => "inference_rate_limited",
        Some("inference_deadline") => "inference_deadline",
        Some("backend_unavailable") => "inference_backend_unavailable",
        Some("incomplete_generation") => "inference_generation_incomplete",
        Some("response_budget") => "inference_response_budget",
        Some("response_content") => "inference_response_invalid",
        Some("context_budget") => "inference_context_budget",
        // An older gate has no verdict contract. The caller falls back to a report.
        Some("response_contract") => CONTRACT_UNSUPPORTED,
        Some("clock_reversed") => "inference_clock_reversed",
        _ => "inference_unavailable",
    }
}
impl<T: InferenceTransport> GateModel<T> {
    fn request(&mut self, messages: &[Message], contract: &str) -> AiResult<Value> {
        ensure(self.model != ModelName::D1, "model_not_admitted")?;
        PromptGuard::new(&CHAR_ESTIMATE, TokenBudget::default()).check(messages)?;
        let request = obj([
            ("version", Value::from(1)),
            ("messages", messages_value(messages)),
            ("model", Value::from(self.model.as_str())),
            ("max_tokens", Value::from(640)),
            ("contract", Value::from(contract)),
        ]);
        let bytes = exchange(&mut self.transport, canonical(&request).as_bytes())?;
        let response = strict::parse(&bytes, &strict::Limits::with_max_bytes(128_000))
            .map_err(|_| AiError::rejected("inference_response_invalid"))?;
        if response.get("status").and_then(Value::as_str) == Some("unavailable") {
            return Err(AiError::rejected(gate_failure(response.get("reason").and_then(Value::as_str))));
        }
        ensure(
            response.get("status").and_then(Value::as_str) == Some("ok")
                && response.get("model").and_then(Value::as_str) == Some(self.model.as_str()),
            "inference_unavailable",
        )?;
        let content = response
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| s.chars().count() <= 12_000)
            .ok_or(AiError::rejected("inference_unavailable"))?;
        strict::parse(content.as_bytes(), &strict::Limits::with_max_bytes(48_000))
            .map_err(|_| AiError::rejected("inference_response_invalid"))
    }
}
impl<T: InferenceTransport> ChatModel for GateModel<T> {
    fn name(&self) -> &str {
        self.model.as_str()
    }
    fn timeout_secs(&self) -> f64 {
        if self.model == ModelName::Fast { 130.0 } else { 250.0 }
    }
    fn supports_report(&self) -> bool {
        true
    }
    fn complete(&mut self, messages: &[Message]) -> AiResult<Value> {
        let contract = if messages.iter().filter(|m| m.role == Role::Assistant).count() >= 3 {
            "investigation_report"
        } else {
            "investigation"
        };
        self.request(messages, contract)
    }
    fn complete_report(&mut self, messages: &[Message]) -> AiResult<Value> {
        self.request(messages, "investigation_report")
    }
}
/// Configured forced-command protocol; transport owns the pinned SSH identity and deadline.
/// No host command, key or SSH argv is accepted from model TOML.
pub struct ProfileGate<T> {
    transport: T,
    profile: crate::profiles::Profile,
}
impl<T: InferenceTransport> ProfileGate<T> {
    /// Caller configuration for this gate, including its optional pinned serving revision.
    pub fn profile(&self) -> &crate::profiles::Profile {
        &self.profile
    }
    /// The model the gate names in every answer: the profile id, which each reply must echo.
    pub fn served_model(&self) -> Option<String> {
        Some(self.profile.id.clone())
    }

    pub fn new(transport: T, profile: crate::profiles::Profile) -> AiResult<Self> {
        profile.validate()?;
        ensure(profile.transport == crate::profiles::Transport::SshGate, "invalid_model_transport")?;
        Ok(Self { transport, profile })
    }
    pub fn decide(
        &mut self,
        event: &spud_proto::Map,
        names: &dyn crate::registry::AssetNames,
    ) -> AiResult<crate::d1::D1Decision> {
        ensure(
            self.profile.prompt_format == crate::profiles::PromptFormat::GateDecision,
            "invalid_model_prompt_format",
        )?;
        let request = crate::d1::decision_request_for(event, names, &self.profile.id);
        let bytes = exchange(&mut self.transport, canonical(&request).as_bytes())?;
        let response = strict::parse(&bytes, &strict::Limits::with_max_bytes(128_000))?;
        crate::d1::validate_decision_for(&response, &self.profile.id)
    }
    /// Line 1 in the form `evidence_v2`: the whole evidence document as the state
    /// ([`crate::front_line::ask`]). A state over the limit is refused before any call.
    pub fn decide_front_line(
        &mut self,
        doc: &crate::evidence_v2::EvidenceV2,
    ) -> AiResult<crate::front_line::FrontLineAnswer> {
        ensure(
            self.profile.prompt_format == crate::profiles::PromptFormat::GateDecision,
            "invalid_model_prompt_format",
        )?;
        crate::front_line::ask(&mut self.transport, doc, &self.profile.id)
    }
    /// Request the separate loaded-identity envelope. Never falls back to the legacy form.
    pub fn decide_front_attested(&mut self, doc: &crate::evidence_v2::EvidenceV2)
        -> AiResult<(crate::front_line::FrontLineAnswer, crate::front_line::ServingClaim)> {
        crate::front_line::ask_attested(&mut self.transport, doc, &self.profile)
    }
    fn request(&mut self, messages: &[Message], contract: &str) -> AiResult<Value> {
        ensure(self.profile.prompt_format == crate::profiles::PromptFormat::Chat, "invalid_model_prompt_format")?;
        self.profile.guard().check(messages)?;
        let request = obj([
            ("version", Value::from(1)),
            ("messages", messages_value(messages)),
            ("model", Value::from(self.profile.id.as_str())),
            ("max_tokens", Value::from(self.profile.output_tokens)),
            ("contract", Value::from(contract)),
        ]);
        let bytes = exchange(&mut self.transport, canonical(&request).as_bytes())?;
        let response = strict::parse(&bytes, &strict::Limits::with_max_bytes(128_000))?;
        if response.get("status").and_then(Value::as_str) == Some("unavailable") {
            return Err(AiError::rejected(gate_failure(response.get("reason").and_then(Value::as_str))));
        }
        ensure(
            response.get("status").and_then(Value::as_str) == Some("ok")
                && response.get("model").and_then(Value::as_str) == Some(self.profile.id.as_str()),
            "inference_unavailable",
        )?;
        let content = response
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| s.chars().count() <= 12_000)
            .ok_or(AiError::rejected("inference_response_invalid"))?;
        Ok(strict::parse(content.as_bytes(), &strict::Limits::with_max_bytes(48_000))?)
    }
}
impl<T: InferenceTransport> ProfileGate<T> {
    /// Ask for a structured verdict. The caller still validates every field.
    pub fn complete_verdict(&mut self, messages: &[Message]) -> AiResult<Value> {
        self.request(messages, "verdict")
    }
    /// Ask for a version 2 verdict (contract `verdict_v2`). A gate that does not know it refuses
    /// before calling the model (`inference_contract_unsupported`). The caller validates it.
    pub fn complete_verdict_v2(&mut self, messages: &[Message]) -> AiResult<Value> {
        self.request(messages, crate::verdict_v2::GATE_CONTRACT_V2)
    }
}
impl<T: InferenceTransport> ChatModel for ProfileGate<T> {
    fn name(&self) -> &str {
        &self.profile.id
    }
    fn timeout_secs(&self) -> f64 {
        self.profile.timeout_seconds as f64
    }
    fn supports_report(&self) -> bool {
        true
    }
    fn complete(&mut self, messages: &[Message]) -> AiResult<Value> {
        let contract = if messages.iter().filter(|m| m.role == Role::Assistant).count() >= 3 {
            "investigation_report"
        } else {
            "investigation"
        };
        self.request(messages, contract)
    }
    fn complete_report(&mut self, messages: &[Message]) -> AiResult<Value> {
        self.request(messages, "investigation_report")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        reply: Vec<u8>,
        calls: usize,
    }
    impl InferenceTransport for Fixture {
        fn exchange(&mut self, request: &[u8]) -> AiResult<Vec<u8>> {
            self.calls += 1;
            let request = strict::parse(request, &strict::Limits::EVENT)?;
            assert_eq!(request.get("contract").and_then(Value::as_str), Some("investigation_report"));
            Ok(self.reply.clone())
        }
    }
    #[test]
    fn gate_envelope_is_bound_and_failures_are_static_codes() {
        let mut model = GateModel {
            transport: Fixture {
                reply: br#"{"status":"unavailable","reason":"backend_unavailable","secret":"DO_NOT_LOG"}"#.to_vec(),
                calls: 0,
            },
            model: ModelName::Security,
        };
        let error = model.complete_report(&[Message::system("instructions")]).unwrap_err();
        assert_eq!(error.code(), "inference_backend_unavailable");
        assert!(!error.to_string().contains("DO_NOT_LOG"));
        model.transport.reply = br#"{"status":"ok","model":"defense-fast","content":"{}"}"#.to_vec();
        assert_eq!(model.complete_report(&[]).unwrap_err().code(), "inference_unavailable");
        let calls = model.transport.calls;
        assert_eq!(
            model.complete_report(&[Message::user("x".repeat(16000))]).unwrap_err().code(),
            "inference_context_overflow"
        );
        assert_eq!(model.transport.calls, calls);
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    struct Reply(Vec<u8>);
    impl InferenceTransport for Reply {
        fn exchange(&mut self, request: &[u8]) -> AiResult<Vec<u8>> {
            let value = strict::parse(request, &strict::Limits::EVENT)?;
            assert_eq!(value.get("model").and_then(Value::as_str), Some("defense-security"));
            assert_eq!(value.get("contract").and_then(Value::as_str), Some("investigation_report"));
            Ok(self.0.clone())
        }
    }
    #[test]
    fn profile_gate_maps_pacing_and_checks_envelope() {
        for (body, code) in [
            (r#"{"status":"unavailable","reason":"busy","secret":"SECRET"}"#, "inference_busy"),
            (r#"{"status":"unavailable","reason":"rate_limit"}"#, "inference_rate_limited"),
            (r#"{"status":"ok","model":"other","content":"{}"}"#, "inference_unavailable"),
        ] {
            let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
            let mut gate = ProfileGate::new(Reply(body.as_bytes().to_vec()), profile).unwrap();
            let error = gate.complete_report(&[]).unwrap_err();
            assert_eq!(error.code(), code);
            assert!(!format!("{error:?}").contains("SECRET"));
        }
        let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        let mut gate = ProfileGate::new(Reply(br#"{"status":"ok","model":"defense-security","content":"{}"}"#.to_vec()), profile).unwrap();
        assert_eq!(gate.complete_report(&[]).unwrap(), strict::parse(b"{}", &strict::Limits::EVENT).unwrap());
    }
}
