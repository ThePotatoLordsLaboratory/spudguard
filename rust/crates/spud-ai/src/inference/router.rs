//! Read-only model choice; model failure never changes the source alert.
use super::ModelName;
pub fn model_for_severity(severity: &str) -> ModelName {
    match severity {
        "low" | "medium" => ModelName::Fast,
        _ => ModelName::Security,
    }
}

use super::transport::InferenceTransport;
use spud_proto::types::ContractVersion;
use crate::{
    error::{AiError, AiResult},
    profiles::{Registry, Role, Transport},
};

enum Client {
    Http(super::http::BlockingHttp),
    Gate(super::ssh::ProfileGate<super::ssh_process::ProcessSsh>),
}
impl Client {
    /// The model named for the last answer ([`InferenceTransport::served_model`]).
    fn served_model(&self) -> Option<String> {
        match self {
            Self::Http(client) => client.served_model(),
            Self::Gate(client) => client.served_model(),
        }
    }
    fn review(&mut self, request: &[u8], scope: &crate::verdict::VerdictScope, single: bool) -> AiResult<Vec<u8>> {
        match self {
            // The same messages, settings and schema as behind the gate (`gate_request`).
            Self::Http(client) => client.review_verdict(request, scope),
            Self::Gate(client) if crate::verdict_v2::request_version(request) == ContractVersion::V2 => {
                // Version 2 asks for its own contract and never falls back to a report: a gate
                // without it refuses, and the case stays open.
                let text = std::str::from_utf8(request).map_err(|_| AiError::rejected("invalid_model_prompt"))?;
                // Evidence version 1: the two messages as before; version 2: three.
                let messages = crate::evidence_v2::review_messages_for(text, &scope.seed_id)?;
                let verdict = client.complete_verdict_v2(&messages)?;
                Ok(spud_proto::canonical::to_vec(&crate::verdict::dedupe_gate_citations(&verdict)))
            }
            Self::Gate(client) => {
                use super::ChatModel;
                let text = std::str::from_utf8(request).map_err(|_| AiError::rejected("invalid_model_prompt"))?;
                // An evidence version 2 request is refused here: it needs verdict version 2.
                let messages = crate::evidence_v2::review_messages_for(text, &scope.seed_id)?;
                match client.complete_verdict(&messages) {
                    Ok(verdict) => Ok(spud_proto::canonical::to_vec(&crate::verdict::dedupe_gate_citations(&verdict))),
                    Err(error) if error.code() == super::ssh::CONTRACT_UNSUPPORTED && !single => {
                        let report = client.complete_report(&messages)?;
                        let verdict = crate::verdict::verdict_from_gate_report(&report)?;
                        Ok(spud_proto::canonical::to_vec(&crate::verdict::dedupe_gate_citations(&verdict)))
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }
}
/// The members of a seed event, exactly those the gate reads.
const SEED_MEMBERS: [&str; 6] = ["event_id", "device_id", "time", "severity", "kind", "message"];

/// The seed event as the review request's own evidence holds it, when the gate can take it as
/// it is: an event of the request whose `event_id` is `seed_id`, with exactly the six members
/// the gate reads, and an event id and device id of the plain form the gate accepts (letters,
/// digits, `_` and `-`, at most 120). Anything else is `None`.
fn seed_from_request(request: &str, seed_id: &str) -> Option<spud_proto::Value> {
    use spud_proto::Value;
    let plain = |s: &str| (1..=120).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let limits = spud_proto::strict::Limits::with_max_bytes(super::transport::MAX_REQUEST_BYTES);
    let value = spud_proto::strict::parse(request.as_bytes(), &limits).ok()?;
    let events = value.get("evidence")?.get("events")?.as_array()?;
    let seed = events.iter().find(|e| e.get("event_id").and_then(Value::as_str) == Some(seed_id))?;
    let members = seed.as_object()?;
    if members.len() != SEED_MEMBERS.len() || !SEED_MEMBERS.iter().all(|k| members.contains_key(*k)) {
        return None;
    }
    if !plain(seed_id) || !members.get("device_id").and_then(Value::as_str).is_some_and(plain) {
        return None;
    }
    Some(seed.clone())
}

/// The user message for the gate. The gate reads the seed object to limit citations to real
/// event ids, and the model reads it as the event under review: it is the seed event exactly
/// as the request's evidence holds it ([`seed_from_request`]). Nothing new leaves the manager
/// by this: the same event is in the request text beside it.
///
/// Until 2026-11-12 every member but the id was a fixed placeholder (`see-request`) and the
/// evidence was only in the request text, a string inside a string. The first model asked
/// that way answered `insufficient_evidence` to 20 of 21 cases: the event it was shown said
/// nothing. The placeholders remain only for a request whose seed the gate could not take as
/// it is (no such event, other members, an id of another form): the gate still needs the six
/// members to limit citations.
pub(crate) fn gate_user_message(request: &str, seed_id: &str) -> String {
    use spud_proto::Value;
    let seed = seed_from_request(request, seed_id).unwrap_or_else(|| {
        crate::util::obj([
            ("event_id", Value::from(seed_id)),
            ("device_id", Value::from("reviewed-device")),
            ("time", Value::from("see-request")),
            ("severity", Value::from("see-request")),
            ("kind", Value::from("see-request")),
            ("message", Value::from("see-request")),
        ])
    });
    crate::util::canonical(&crate::util::obj([
        ("untrusted_seed_event", seed),
        ("untrusted_review_request", Value::from(request)),
    ]))
}
/// One configured model asked once per request: no shadow, no fallback and no report retry.
/// For the evaluation command, which compares requests on one model during an approved window.
/// Qualification is not checked here because a candidate is evaluated before it is qualified;
/// the transport's own limits (literal addresses, pins, deadlines, byte caps) all still apply.
pub struct OneModel {
    client: Client,
}
impl OneModel {
    /// HTTP needs no connection; an SSH gate profile needs the operator's connection.
    pub fn new(profile: &crate::profiles::Profile, gate: Option<super::ssh_process::GateConnection>) -> AiResult<Self> {
        let client = match profile.transport {
            Transport::Http => Client::Http(super::http::BlockingHttp::from_profile(profile.clone(), rustls::RootCertStore::empty())?),
            Transport::SshGate => {
                let connection = gate.ok_or(AiError::rejected("ssh_gate_not_configured"))?;
                let process = super::ssh_process::ProcessSsh::new(connection, profile)?;
                Client::Gate(super::ssh::ProfileGate::new(process, profile.clone())?)
            }
        };
        Ok(Self { client })
    }
    /// A model named from the console ([`super::http::custom`]): no receipt, so its answers are
    /// only ever advice. `id` is its name in records.
    pub fn custom(target: super::http::CustomModel, id: &str, call_seconds: u64) -> AiResult<Self> {
        crate::error::ensure(action_call_seconds_allowed(call_seconds), "live_model_call_seconds")?;
        Ok(Self { client: Client::Http(super::http::BlockingHttp::from_custom(target, id, call_seconds)?) })
    }
    /// One model reached through a signed-in OAuth provider (`OAuthTokenStore`). Advice only.
    pub fn oauth(
        target: super::http::OAuthChatTarget,
        roots: rustls::RootCertStore,
        id: &str,
        call_seconds: u64,
    ) -> AiResult<Self> {
        crate::error::ensure(action_call_seconds_allowed(call_seconds), "live_model_call_seconds")?;
        Ok(Self { client: Client::Http(super::http::BlockingHttp::from_oauth(target, roots, id, call_seconds)?) })
    }
    /// The model the server named for the last answer ([`InferenceTransport::served_model`]).
    pub fn served_model(&self) -> Option<String> {
        self.client.served_model()
    }
    /// One call. The request's `schema` chooses the verdict contract, as in [`HttpReview`].
    pub fn review(&mut self, request: &[u8], scope: &crate::verdict::VerdictScope) -> AiResult<Vec<u8>> {
        crate::error::ensure(request.len() <= super::transport::MAX_REQUEST_BYTES, "inference_context_budget")?;
        self.client.review(request, scope, true)
    }
    /// One configured model under the live single-call rule ([`single_call_profile`]): the
    /// client the manager's reviewer uses for that profile, for qualifying it before it has a
    /// receipt. A profile that breaks the rule is refused (`live_model_single_call_budget`)
    /// before any connection is made.
    pub fn single(profile: &crate::profiles::Profile, gate: Option<super::ssh_process::GateConnection>) -> AiResult<Self> {
        Self::single_within(profile, gate, SINGLE_CALL_SECONDS)
    }
    /// [`OneModel::single`] under a site's own limit for one call (`[review] call_seconds`,
    /// [`MIN_CALL_SECONDS`] to [`MAX_CALL_SECONDS`]; a limit outside is refused as
    /// `live_model_call_seconds`).
    pub fn single_within(
        profile: &crate::profiles::Profile,
        gate: Option<super::ssh_process::GateConnection>,
        call_seconds: u64,
    ) -> AiResult<Self> {
        profile.validate()?;
        crate::error::ensure(single_call_profile_within(profile, call_seconds)?, "live_model_single_call_budget")?;
        Self::new(profile, gate)
    }
    /// One call, its reply read and validated exactly as [`HttpReview`] does it for the
    /// manager: against the version the request names, and only that one.
    pub fn review_validated(
        &mut self,
        request: &[u8],
        scope: &crate::verdict::VerdictScope,
    ) -> AiResult<crate::verdict_v2::AnyVerdict> {
        let version = crate::verdict_v2::request_version(request);
        let bytes = self.review(request, scope)?;
        validated(version, &bytes, scope)
    }
    /// [`OneModel::review_validated`] with thinking switched on and `thinking_tokens` of room for
    /// it (`super::gate_request::thinking_payload`), over HTTP only
    /// (`experiment_thinking_needs_http` for an SSH gate, whose far side builds its own request).
    /// Only for `sg-verdict-eval report --experiment-thinking`: crate-private, so the manager
    /// and `spudd qualify-model` cannot send a thinking request.
    pub(crate) fn review_validated_thinking(
        &mut self,
        request: &[u8],
        scope: &crate::verdict::VerdictScope,
        thinking_tokens: u32,
    ) -> AiResult<crate::verdict_v2::AnyVerdict> {
        crate::error::ensure(request.len() <= super::transport::MAX_REQUEST_BYTES, "inference_context_budget")?;
        let Client::Http(client) = &mut self.client else { return Err(AiError::rejected("experiment_thinking_needs_http")) };
        let version = crate::verdict_v2::request_version(request);
        let bytes = client.review_verdict_thinking(request, scope, thinking_tokens)?;
        validated(version, &bytes, scope)
    }
}
/// A reply read and validated as [`HttpReview`] does it: against `version` only.
fn validated(
    version: ContractVersion,
    bytes: &[u8],
    scope: &crate::verdict::VerdictScope,
) -> AiResult<crate::verdict_v2::AnyVerdict> {
    let reply = spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::with_max_bytes(crate::verdict::MAX_VERDICT_BYTES))
        .map_err(|_| AiError::rejected("inference_response_invalid"))?;
    crate::verdict_v2::validate_model_verdict_for(version, &reply, scope)
}
impl OneModel {
    /// Line 3's client (`action_review`, `docs/MODEL-LINES.md`): one configured model asked once
    /// per request, as [`OneModel::single_within`], under line 3's own limit for one call
    /// (`[review.action] call_seconds`, [`MIN_CALL_SECONDS`] to [`MAX_ACTION_CALL_SECONDS`];
    /// outside is `live_model_call_seconds`). The profile must have the role `action_review`
    /// (`invalid_model_role`), a `timeout_seconds` of at most `call_seconds` and the conservative
    /// tokenizer (`live_model_single_call_budget`). Qualification is not checked here: line 3 is
    /// asked in trial and decides nothing alone. Every limit of the transport still applies; the
    /// SSH gate's deadline is the profile's own `timeout_seconds`.
    pub fn action_review_within(
        profile: &crate::profiles::Profile,
        gate: Option<super::ssh_process::GateConnection>,
        call_seconds: u64,
    ) -> AiResult<Self> {
        profile.validate()?;
        crate::error::ensure(profile.roles.contains(&Role::ActionReview), "invalid_model_role")?;
        crate::error::ensure(action_call_seconds_allowed(call_seconds), "live_model_call_seconds")?;
        crate::error::ensure(
            profile.timeout_seconds <= call_seconds && profile.tokenizer == crate::profiles::TokenizerMode::Conservative,
            "live_model_single_call_budget",
        )?;
        Self::new(profile, gate)
    }
}
/// The largest limit for one line 3 call (`[review.action] call_seconds`): a large model loaded
/// on demand may take minutes. Line 3 holds no case's lease and keeps no case waiting, so the
/// bounds sized from [`MAX_CALL_SECONDS`] do not apply to it.
pub const MAX_ACTION_CALL_SECONDS: u64 = 900;
/// Whether `call_seconds` is a limit a site may set for line 3.
pub fn action_call_seconds_allowed(call_seconds: u64) -> bool {
    (MIN_CALL_SECONDS..=MAX_ACTION_CALL_SECONDS).contains(&call_seconds)
}
/// The longest a single live call may take by default, in seconds: the manager reads alerts
/// while a call runs, and a call holds the shared model host. A site may set its own limit
/// (`[review] call_seconds`, [`MIN_CALL_SECONDS`] to [`MAX_CALL_SECONDS`]) for a slow model host.
pub const SINGLE_CALL_SECONDS: u64 = 30;
/// The smallest limit for one live call a site may set.
pub const MIN_CALL_SECONDS: u64 = 5;
/// The largest limit for one live call a site may set. Every bound sized from the limit still
/// holds at this value: the reviewer's lease (the limit plus 120 seconds) stays far inside the
/// fallback deadline rule (`model_fallback_deadline_budget`, 1,200 seconds), and a call still
/// ends well before a case kept waiting for it reaches its default wait (900 seconds).
pub const MAX_CALL_SECONDS: u64 = 300;
/// Whether `call_seconds` is a limit a site may set.
pub fn call_seconds_allowed(call_seconds: u64) -> bool {
    (MIN_CALL_SECONDS..=MAX_CALL_SECONDS).contains(&call_seconds)
}
/// The live single-call rule for one profile: a time limit of at most [`SINGLE_CALL_SECONDS`]
/// and the conservative tokenizer (no second request to count tokens).
pub fn single_call_profile(profile: &crate::profiles::Profile) -> bool {
    profile.timeout_seconds <= SINGLE_CALL_SECONDS && profile.tokenizer == crate::profiles::TokenizerMode::Conservative
}
/// [`single_call_profile`] under a site's own limit: a time limit of at most `call_seconds`.
/// A limit outside [`MIN_CALL_SECONDS`] to [`MAX_CALL_SECONDS`] is refused
/// (`live_model_call_seconds`).
pub fn single_call_profile_within(profile: &crate::profiles::Profile, call_seconds: u64) -> AiResult<bool> {
    crate::error::ensure(call_seconds_allowed(call_seconds), "live_model_call_seconds")?;
    Ok(profile.timeout_seconds <= call_seconds && profile.tokenizer == crate::profiles::TokenizerMode::Conservative)
}
/// Qualified role selection. SSH requires a separately supplied operator connection. Every
/// active profile of the role must hold a receipt of its own ([`Registry::has_receipt`]):
/// `model_not_qualified` otherwise, also for an exact shipped profile.
pub struct HttpReview {
    registry: Registry,
    role: Role,
    clients: std::collections::BTreeMap<String, Client>,
    lease_seconds: u32,
    has_gate: bool,
    single: bool,
    /// The profile that gave the last answer and the model its server named.
    last: Option<(String, Option<String>)>,
}
impl HttpReview {
    pub fn new(registry: Registry, role: Role, roots: rustls::RootCertStore) -> AiResult<Self> {
        Self::with_gate(registry, role, roots, None)
    }
    pub fn with_gate(
        registry: Registry, role: Role, roots: rustls::RootCertStore,
        gate: Option<super::ssh_process::GateConnection>,
    ) -> AiResult<Self> {
        let ordered = registry.ordered(role);
        if !ordered.iter().any(|p| (p.transport == Transport::Http || gate.is_some()) && p.mode == crate::profiles::Mode::Active) {
            return Err(AiError::rejected("http_model_not_configured"));
        }
        // Answers from this client count in review: every active profile needs its own receipt
        // for the fixture set; a shipped profile is not qualified by being shipped.
        crate::error::ensure(
            ordered.iter().filter(|p| p.mode == crate::profiles::Mode::Active).all(|p| registry.has_receipt(&p.id)),
            "model_not_qualified",
        )?;
        let lease_seconds = ordered.iter().map(|p| p.timeout_seconds as u32).sum::<u32>() + 120;
        crate::error::ensure(lease_seconds <= 1200, "model_fallback_deadline_budget")?;
        let mut clients = std::collections::BTreeMap::new();
        for profile in ordered {
            if profile.transport == Transport::Http {
                // A failed client remains unavailable; later profiles can still answer.
                if let Ok(client) = super::http::BlockingHttp::from_profile(profile.clone(), roots.clone()) {
                    clients.insert(profile.id.clone(), Client::Http(client));
                }
            } else if let Some(connection) = &gate {
                let process = super::ssh_process::ProcessSsh::new(connection.clone(), profile)?;
                clients.insert(profile.id.clone(), Client::Gate(super::ssh::ProfileGate::new(process, profile.clone())?));
            }
        }
        Ok(Self { registry, role, clients, lease_seconds, has_gate: gate.is_some(), single: false, last: None })
    }
    /// Live mode permits exactly one physical completion: no shadow, fallback,
    /// remote tokenizer or legacy gate contract retry. Qualifications still apply.
    pub fn single_with_gate(
        registry: Registry, role: Role, roots: rustls::RootCertStore,
        gate: Option<super::ssh_process::GateConnection>,
    ) -> AiResult<Self> {
        Self::single_with_gate_within(registry, role, roots, gate, SINGLE_CALL_SECONDS)
    }
    /// [`HttpReview::single_with_gate`] under a site's own limit for one call
    /// (`[review] call_seconds`): the one profile's `timeout_seconds` must be at most
    /// `call_seconds`. The transport's deadlines and the lease follow the profile's own limit.
    pub fn single_with_gate_within(
        registry: Registry, role: Role, roots: rustls::RootCertStore,
        gate: Option<super::ssh_process::GateConnection>,
        call_seconds: u64,
    ) -> AiResult<Self> {
        crate::error::ensure(call_seconds_allowed(call_seconds), "live_model_call_seconds")?;
        let profiles = registry.ordered(role);
        crate::error::ensure(profiles.len() == 1 && profiles.iter().all(|p|
            p.mode == crate::profiles::Mode::Active && single_call_profile_within(p, call_seconds).unwrap_or(false)),
            "live_model_single_call_budget")?;
        let mut client = Self::with_gate(registry, role, roots, gate)?;
        client.single = true;
        Ok(client)
    }
    pub fn health_warnings(&self) -> &[String] {
        self.registry.health_warnings()
    }
    /// The profile id that gave the last accepted answer.
    pub fn answered_by(&self) -> Option<&str> {
        self.last.as_ref().map(|(id, _)| id.as_str())
    }
}
impl InferenceTransport for HttpReview {
    fn exchange(&mut self, _: &[u8]) -> AiResult<Vec<u8>> {
        Err(AiError::rejected("inference_scope_required"))
    }
    fn review(&mut self, request: &[u8], scope: &crate::verdict::VerdictScope) -> AiResult<Vec<u8>> {
        crate::error::ensure(request.len() <= super::transport::MAX_REQUEST_BYTES, "inference_context_budget")?;
        let clients = &mut self.clients;
        let mut response = None;
        let mut last = None;
        self.last = None;
        // The request states its verdict contract version; each reply is validated against it.
        let version = crate::verdict_v2::request_version(request);
        self.registry.review_versioned(self.role, scope, version, |profile| {
            let client = clients.get_mut(&profile.id).ok_or(AiError::rejected("inference_unavailable"))?;
            let bytes = client.review(request, scope, self.single)?;
            let reply = spud_proto::strict::parse(
                &bytes,
                &spud_proto::strict::Limits::with_max_bytes(crate::verdict::MAX_VERDICT_BYTES),
            )
            .map_err(|_| AiError::rejected("inference_response_invalid"))?;
            response = Some(bytes);
            last = Some((profile.id.clone(), client.served_model()));
            Ok(reply)
        })?;
        self.last = last;
        response.ok_or(AiError::rejected("inference_unavailable"))
    }
    fn served_model(&self) -> Option<String> {
        self.last.as_ref().and_then(|(_, served)| served.clone())
    }
    fn lease_seconds(&self) -> u32 {
        self.lease_seconds
    }
    fn adapter_name(&self) -> &'static str {
        if self.has_gate { "configured_models" } else { "configured_http" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn the_seed_has_the_exact_shape_the_gate_needs_to_limit_citations() {
        // The gate only constrains citations for exactly these six seed fields.
        let text = gate_user_message("request text", "evt-1");
        let value = spud_proto::strict::parse(text.as_bytes(), &Default::default()).unwrap();
        let seed = value.get("untrusted_seed_event").unwrap().as_object().unwrap();
        let mut keys: Vec<&str> = seed.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["device_id", "event_id", "kind", "message", "severity", "time"]);
        assert_eq!(seed.get("event_id").and_then(spud_proto::Value::as_str), Some("evt-1"));
        assert_eq!(value.get("untrusted_review_request").and_then(spud_proto::Value::as_str), Some("request text"));
    }
    #[test]
    fn the_gate_is_shown_the_seed_event_itself_and_placeholders_only_when_it_could_not_take_it() {
        use spud_proto::Value;
        let event = |id: &str, device: &str| {
            crate::util::obj([
                ("event_id", Value::from(id)),
                ("device_id", Value::from(device)),
                ("time", Value::from(1_800_000_000i64)),
                ("severity", Value::from("high")),
                ("kind", Value::from("endpoint_alert")),
                ("message", Value::from("{\"full_log\":\"sshd[812]: Accepted publickey for backup from 192.0.2.10\"}")),
            ])
        };
        let request = |events: Vec<Value>| {
            crate::util::canonical(&crate::util::obj([
                ("schema", Value::from("spudguard.offline-review.v1")),
                ("evidence", crate::util::obj([("events", Value::Array(events))])),
            ]))
        };
        let shown = |request: &str, seed: &str| {
            let text = gate_user_message(request, seed);
            let value = spud_proto::strict::parse(text.as_bytes(), &Default::default()).unwrap();
            // The request text always travels beside the seed, unchanged.
            assert_eq!(value.get("untrusted_review_request").and_then(Value::as_str), Some(request));
            value.get("untrusted_seed_event").unwrap().clone()
        };
        // The seed of the request, as it is: the model reads the event, not a placeholder.
        let text = request(vec![event("other-1", "guest-01"), event("evt-1", "guest-01")]);
        let seed = shown(&text, "evt-1");
        assert_eq!(seed, event("evt-1", "guest-01"));
        assert!(seed.get("message").and_then(Value::as_str).unwrap().contains("Accepted publickey"));
        // Placeholders when the gate could not take the seed as it is, with the six members
        // it needs: no such event, an id of another form, one member more, one fewer.
        let placeholder = |seed: &Value, id: &str| {
            assert_eq!(seed.as_object().unwrap().len(), 6);
            assert_eq!(seed.get("event_id").and_then(Value::as_str), Some(id));
            assert_eq!(seed.get("message").and_then(Value::as_str), Some("see-request"));
            assert_eq!(seed.get("device_id").and_then(Value::as_str), Some("reviewed-device"));
        };
        placeholder(&shown(&text, "evt-9"), "evt-9");
        placeholder(&shown(&request(vec![event("evt-1", "guest 01")]), "evt-1"), "evt-1");
        let mut more = event("evt-1", "guest-01");
        more.as_object_mut().unwrap().insert("extra".into(), Value::from("x"));
        placeholder(&shown(&request(vec![more]), "evt-1"), "evt-1");
        let mut fewer = event("evt-1", "guest-01");
        fewer.as_object_mut().unwrap().remove("kind");
        placeholder(&shown(&request(vec![fewer]), "evt-1"), "evt-1");
        placeholder(&shown("not json", "evt-1"), "evt-1");
    }
    /// The exact bytes a version 1 review sends to the gate, and the verdict it reads back,
    /// pinned from the code as it was before verdict contract version 2 existed.
    pub(crate) fn v1_review_request() -> Vec<u8> {
        let scope = crate::verdict::VerdictScope {
            seed_id: "evt-1".into(),
            observed: ["evt-1".into()].into(),
            context_only: Default::default(),
            aliases: Some(crate::verdict::AliasMap::assign(["evt-1"]).unwrap()),
        };
        // The manager's `review_one` request, built the same way.
        spud_proto::canonical::to_vec(&crate::util::obj([
            ("schema", spud_proto::Value::from("spudguard.offline-review.v1")),
            ("instruction", spud_proto::Value::from("Review untrusted evidence only; no tools or executable actions; execution must be none. Cite the seed as E1.")),
            ("evidence", crate::util::obj([("events", spud_proto::Value::Array(vec![]))])),
            ("response_format", crate::verdict::verdict_response_format(&scope)),
        ]))
    }
    pub(crate) const V1_ANSWER: &str = r#"{"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,"primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
    /// A router whose one active gate profile runs `script` as its SSH program.
    fn gate_router(dir: &std::path::Path, script: &str) -> HttpReview {
        let path = dir.join("ssh-fixture");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let connection = super::super::ssh_process::GateConnection {
            host: "gate.example.invalid".into(), user: "example".into(),
            identity_file: "/example/key".into(), known_hosts_file: "/example/pins".into(), bind_address: None,
        };
        let config = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap();
        let registry = Registry::new(config, &crate::profiles::Qualifications::shipped_for_tests("legacy"), "legacy").unwrap();
        let mut router = HttpReview::with_gate(registry, Role::Investigate, rustls::RootCertStore::empty(), Some(connection.clone())).unwrap();
        let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        let mut process = super::super::ssh_process::ProcessSsh::new(connection, &profile).unwrap();
        process.fake_executable(path);
        router.clients.insert(profile.id.clone(), Client::Gate(super::super::ssh::ProfileGate::new(process, profile).unwrap()));
        router
    }
    fn seed_scope() -> crate::verdict::VerdictScope {
        crate::verdict::VerdictScope {
            seed_id: "evt-1".into(), observed: ["evt-1".into()].into(), context_only: Default::default(),
            aliases: Some(crate::verdict::AliasMap::assign(["evt-1"]).unwrap()),
        }
    }
    /// A fake gate that keeps what it was sent and answers `content`.
    fn recording_gate(seen: &std::path::Path, content: &str) -> String {
        let body = serde_json::json!({"status":"ok","model":"defense-security","content":content}).to_string();
        format!("#!/bin/sh\n/bin/cat >'{}'\nprintf '%s' '{body}'\n", seen.display())
    }
    /// The digest of the bytes a version 1 review sends to the gate. Recorded first from the
    /// code as it was before verdict contract version 2 existed (commit ee0a90f); changed on
    /// 2026-11-12 only by the new version 1 system line (`GATE_SYSTEM_V1`). The request itself
    /// (`V1_REQUEST_SHA256`) and the reply are unchanged.
    const V1_SENT_SHA256: &str = "592d3c7a3074d832b8b99b625fd2293dd6f6ac31a26c041845302adfb25543ad";
    const V1_REQUEST_SHA256: &str = "b345bb173deb06cecbce5579137d08552c2677148882d9372aacf6937aa2ff79";
    const V1_REPLY: &str = r#"{"abstain":false,"confidence":"medium","context_evidence":[],"disposition":"needs_review","execution":"none","primary_evidence":["E1"],"summary":"x","type":"verdict","uncertainty":[]}"#;
    /// Every case of the shipped qualification set, asked in version 1 over the gate, fits the
    /// shipped 4,096-token gate profile with its conservative character estimate.
    #[test]
    fn every_qualification_case_fits_the_gate_profile_in_version_1() {
        let set = crate::verdict_eval::load_set(include_bytes!("../../tests/fixtures/verdict-v2-eval.json")).unwrap();
        let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        assert_eq!((profile.transport, profile.context_tokens), (Transport::SshGate, 4096));
        let guard = profile.guard();
        let mut largest = 0;
        for case in &set.cases {
            let request = String::from_utf8(case.request(ContractVersion::V1).unwrap()).unwrap();
            let messages = [
                crate::budget::Message::system(crate::verdict_v2::GATE_SYSTEM_V1),
                crate::budget::Message::user(gate_user_message(&request, &case.scope().unwrap().seed_id)),
            ];
            let size = guard.check(&messages).unwrap_or_else(|e| panic!("{}: {e:?}", case.id));
            largest = largest.max(size.tokens);
        }
        assert!(largest <= guard.prompt_tokens_available(), "{largest}");
    }
    #[test]
    fn an_existing_version_1_request_still_roundtrips() {
        let _test = super::super::ssh_process::TEST_SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("stdin");
        let mut router = gate_router(dir.path(), &recording_gate(&seen, V1_ANSWER));
        let request = v1_review_request();
        assert_eq!(spud_proto::digest::sha256_hex(&request).as_str(), V1_REQUEST_SHA256);
        let reply = router.review(&request, &seed_scope()).unwrap();
        let sent = std::fs::read(&seen).unwrap();
        assert_eq!(spud_proto::digest::sha256_hex(&sent).as_str(), V1_SENT_SHA256, "{}", String::from_utf8_lossy(&sent));
        assert_eq!(String::from_utf8(reply).unwrap(), V1_REPLY);
        // A version 2 answer to a version 1 request is refused, as before.
        let v2_answer = V1_ANSWER.replace(r#""type":"verdict","#, r#""type":"verdict","contract_version":2,"rule_assessment":"consistent","proposed_action":"none","#);
        let mut router = gate_router(dir.path(), &recording_gate(&seen, &v2_answer));
        assert_eq!(router.review(&request, &seed_scope()).unwrap_err().code(), "unexpected_fields");
    }
    #[test]
    fn a_version_2_review_asks_for_its_own_contract_and_validates_both_members() {
        let _test = super::super::ssh_process::TEST_SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("stdin");
        let request = spud_proto::canonical::to_vec(&crate::verdict_v2::review_request(
            ContractVersion::V2, &crate::util::obj([("events", spud_proto::Value::Array(vec![]))]), &seed_scope()));
        let answer = r#"{"type":"verdict","contract_version":2,"disposition":"suspicious","confidence":"high","abstain":false,"rule_assessment":"inconsistent","proposed_action":"restrict_guest","primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
        let mut router = gate_router(dir.path(), &recording_gate(&seen, answer));
        let reply = router.review(&request, &seed_scope()).unwrap();
        let sent = spud_proto::strict::parse(&std::fs::read(&seen).unwrap(), &Default::default()).unwrap();
        assert_eq!(sent.get("contract").and_then(spud_proto::Value::as_str), Some("verdict_v2"));
        assert_eq!(sent.get("version").and_then(spud_proto::Value::as_i64), Some(1), "the gate envelope is unchanged");
        let system = sent.get("messages").and_then(|m| m.as_array()).and_then(|m| m.first()).and_then(|m| m.get("content")).and_then(spud_proto::Value::as_str);
        assert_eq!(system, Some(crate::verdict_v2::GATE_SYSTEM_V2));
        let reply = spud_proto::strict::parse(&reply, &Default::default()).unwrap();
        let v = crate::verdict_v2::validate_model_verdict_v2(&reply, &seed_scope()).unwrap();
        assert_eq!(v.verdict.primary_evidence, ["evt-1"]);
        // A version 1 answer, or a proposal the rule refuses, is not accepted for a version 2 request.
        for (bad, code) in [
            (V1_ANSWER.to_string(), "unexpected_fields"),
            (answer.replace(r#""disposition":"suspicious""#, r#""disposition":"needs_review""#), "verdict_proposal_inconsistent"),
            (answer.replace("restrict_guest", "hold_guest"), "invalid_proposed_action"),
        ] {
            let mut router = gate_router(dir.path(), &recording_gate(&seen, &bad));
            assert_eq!(router.review(&request, &seed_scope()).unwrap_err().code(), code, "{bad}");
        }
        // A gate without the version 2 contract refuses it; there is no report fallback.
        let refused = r#"{"status":"unavailable","reason":"response_contract"}"#;
        let mut router = gate_router(dir.path(), &format!("#!/bin/sh\n/bin/cat >/dev/null\nprintf '%s' '{refused}'\n"));
        assert_eq!(router.review(&request, &seed_scope()).unwrap_err().code(), "inference_contract_unsupported");
    }
    /// An evidence version 2 review goes to the gate as three messages under the version 2
    /// contract, and its answer is validated against the document's own ids.
    #[test]
    fn an_evidence_version_2_review_sends_three_messages_and_validates_their_ids() {
        let _test = super::super::ssh_process::TEST_SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("stdin");
        let doc = crate::testkit::ev2::first_slice_login();
        let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        let fitted = crate::evidence_v2::fit(&doc, &profile.guard()).unwrap();
        let seed = doc.seed_id();
        let answer = serde_json::json!({"type":"verdict","contract_version":2,"disposition":"expected_activity","confidence":"high",
            "abstain":false,"rule_assessment":"consistent","proposed_action":"none","primary_evidence":[seed],
            "context_evidence":["E2"],"uncertainty":[],"summary":"Routine.","execution":"none"}).to_string();
        let mut router = gate_router(dir.path(), &recording_gate(&seen, &answer));
        let reply = router.review(&fitted.request, &fitted.scope.scope).unwrap();
        let sent = spud_proto::strict::parse(&std::fs::read(&seen).unwrap(), &Default::default()).unwrap();
        assert_eq!(sent.get("contract").and_then(spud_proto::Value::as_str), Some("verdict_v2"));
        assert_eq!(sent.get("messages").unwrap(), &crate::budget::messages_value(&fitted.messages));
        let reply = spud_proto::strict::parse(&reply, &Default::default()).unwrap();
        let review = crate::evidence_v2::validate_reply(&reply, &fitted.scope).unwrap();
        assert_eq!((review.own_ids.as_slice(), review.other_ids.as_slice()), ([seed.to_owned()].as_slice(), ["E2".to_owned()].as_slice()));
        // rules_context is context only: as primary evidence the answer is refused.
        let primary = answer.replace(r#""primary_evidence":[""#, r#""primary_evidence":["E2",""#).replace(r#""context_evidence":["E2"]"#, r#""context_evidence":[]"#);
        let mut router = gate_router(dir.path(), &recording_gate(&seen, &primary));
        assert_eq!(router.review(&fitted.request, &fitted.scope.scope).unwrap_err().code(), "context_is_not_independent_confirmation");
        // Asked with the version 1 contract, an evidence version 2 request never leaves.
        let mut v1 = spud_proto::strict::parse(&fitted.request, &Default::default()).unwrap();
        if let spud_proto::Value::Object(m) = &mut v1 {
            m.insert("schema".into(), spud_proto::Value::from(crate::verdict_v2::REVIEW_SCHEMA_V1));
        }
        std::fs::remove_file(&seen).unwrap();
        let mut router = gate_router(dir.path(), &recording_gate(&seen, &answer));
        assert_eq!(router.review(&spud_proto::canonical::to_vec(&v1), &fitted.scope.scope).unwrap_err().code(), "evidence_version_needs_verdict_v2");
        assert!(!seen.exists());
    }
    /// A shipped profile is not qualified by being shipped: with no receipt it cannot start the
    /// live reviewer, whatever the site's limit for one call (review 2026-11-27, F3).
    #[test]
    fn a_shipped_profile_without_a_receipt_does_not_start_live_review() {
        let connection = super::super::ssh_process::GateConnection {
            host: "gate.example.invalid".into(), user: "example".into(),
            identity_file: "/example/key".into(), known_hosts_file: "/example/pins".into(), bind_address: None,
        };
        let set = format!("ev2-{}", "0".repeat(64));
        let start = |receipts: &crate::profiles::Qualifications| {
            let config = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap();
            let registry = Registry::new(config, receipts, &set).unwrap();
            HttpReview::single_with_gate_within(registry, Role::Investigate, rustls::RootCertStore::empty(), Some(connection.clone()), 250)
        };
        assert_eq!(start(&crate::profiles::Qualifications::default()).err().map(|e| e.code()), Some("model_not_qualified"));
        let config = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap();
        let registry = Registry::new(config, &crate::profiles::Qualifications::default(), &set).unwrap();
        assert!(HttpReview::with_gate(registry, Role::Investigate, rustls::RootCertStore::empty(), Some(connection.clone()))
            .is_err_and(|e| e.code() == "model_not_qualified"));
        // With its own receipt for the set it starts.
        assert!(start(&crate::profiles::Qualifications::shipped_for_tests(&set)).is_ok());
        // The offline paths keep the shipped exemption: the registry itself still builds.
        let config = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap();
        let registry = Registry::new(config, &crate::profiles::Qualifications::default(), &set).unwrap();
        assert!(!registry.has_receipt("defense-security"));
    }
    #[test]
    fn configured_gate_routes_and_validates_scoped_verdict() {
        let _test = super::super::ssh_process::TEST_SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh-fixture");
        let connection = super::super::ssh_process::GateConnection {
            host: "gate.example.invalid".into(), user: "example".into(),
            identity_file: "/example/key".into(), known_hosts_file: "/example/pins".into(), bind_address: None,
        };
        let config = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap();
        let registry = Registry::new(config, &crate::profiles::Qualifications::shipped_for_tests("legacy"), "legacy").unwrap();
        let mut router = HttpReview::with_gate(registry, Role::Investigate, rustls::RootCertStore::empty(), Some(connection.clone())).unwrap();
        let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        let mut process = super::super::ssh_process::ProcessSsh::new(connection, &profile).unwrap();
        process.fake_executable(path.clone());
        router.clients.insert(profile.id.clone(), Client::Gate(super::super::ssh::ProfileGate::new(process, profile).unwrap()));
        let scope = crate::verdict::VerdictScope { seed_id: "seed".into(), observed: ["seed".into()].into(), ..Default::default() };
        // The exact shape the real gate forces models to use.
        let good = r#"{"type":"report","summary":"Review this.","evidence_ids":["seed"],"proposals":[]}"#;
        let verdict_shape = r#"{"type":"verdict","disposition":"needs_review","confidence":"high","abstain":false,"primary_evidence":["seed"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
        for (content, accepted) in [(good.to_string(), true), (good.replace("seed", "forged"), false),
            (good.replace(r#""proposals":[]"#, r#""proposals":[],"execution":"quarantine""#), false)] {
            // An older gate refuses the verdict contract, then answers the report request.
            let body = serde_json::json!({"status":"ok","model":"defense-security","content":content}).to_string();
            let refused = r#"{"status":"unavailable","reason":"response_contract"}"#;
            std::fs::write(&path, format!("#!/bin/sh\ninput=$(/bin/cat)\ncase \"$input\" in\n*'\"contract\":\"verdict\"'*) printf '%s' '{refused}';;\n*) printf '%s' '{body}';;\nesac\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            let result = router.review(b"untrusted evidence", &scope);
            assert_eq!(result.is_ok(), accepted);
            if content.contains("forged") {
                assert_eq!(result.unwrap_err().code(), "invalid_citations", "the real reason must survive");
            }
        }
        // A gate with the verdict contract answers directly, and every field is still checked.
        let direct = verdict_shape.replace(r#""confidence":"high""#, r#""confidence":"medium""#);
        for (content, accepted) in [(direct.clone(), true), (direct.replace(r#"["seed"]"#, r#"["forged"]"#), false),
            (direct.replace(r#""execution":"none""#, r#""execution":"quarantine""#), false), (good.to_string(), false)] {
            let body = serde_json::json!({"status":"ok","model":"defense-security","content":content}).to_string();
            std::fs::write(&path, format!("#!/bin/sh\n/bin/cat >/dev/null\nprintf '%s' '{body}'\n")).unwrap();
            assert_eq!(router.review(b"untrusted evidence", &scope).is_ok(), accepted, "{content}");
        }
        for (reason, expected) in [("busy", "inference_busy"), ("rate_limit", "inference_rate_limited")] {
            let body = serde_json::json!({"status":"unavailable","reason":reason}).to_string();
            std::fs::write(&path, format!("#!/bin/sh\n/bin/cat >/dev/null\nprintf '%s' '{body}'\n")).unwrap();
            assert_eq!(router.review(b"untrusted evidence", &scope).unwrap_err().code(), expected);
        }
        assert_eq!(router.lease_seconds(), 370);
        assert_eq!(router.adapter_name(), "configured_models");
    }
}
