//! Literal-local-IP endpoint validation; no DNS names, credentials or redirects.
//!
//! **Which links (review 2026-11-27, F2).** Plain `http://` only to a loopback address (a local
//! server, or a pinned SSH tunnel ending here), unless the profile says
//! `plain_http_on_private_network = true` for a private address; never to a public one.
//! `https://` to a private address (a public one with `allow_external`) needs a working
//! certificate check: roots from the caller or the profile's `ca_file`, else the client is
//! refused (`model_endpoint_needs_certificate_check`). A `key_file` needs `https` or loopback.
use crate::error::{AiError, AiResult, ensure};

pub mod custom;
pub use custom::{CustomModel, ModelProbe, ProbeResult, endpoint_for_custom, probe_chat_model, probe_model, system_roots};
pub mod oauth_client;
pub mod provider_verify;
pub use provider_verify::{
    DiscoveredModel, ModelList, ModelListCache, NetworkAccess, ProviderConnection, VerifyOutcome, discover_models,
    verify_provider_connection,
};
pub use oauth_client::{OAuthChatTarget, oauth_profile};

/// A literal local endpoint: loopback over plain HTTP, or a private address over HTTPS.
pub fn local_endpoint(text: &str) -> AiResult<reqwest::Url> {
    endpoint(text, false)
}
/// Whether the URL's host is a loopback address.
pub fn is_loopback(url: &reqwest::Url) -> bool {
    url.host_str()
        .and_then(|h| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
}
/// Whether an address is in `fd00:ec2::/32`, where a cloud machine finds its own credentials
/// (`fd00:ec2::254`) and other services. They are unique-local, so the local rules alone would take
/// them.
fn is_cloud_service(ip: std::net::IpAddr) -> bool {
    matches!(ip, std::net::IpAddr::V6(ip) if matches!(ip.segments(), [0xfd00, 0x0ec2, ..]))
}
/// [`endpoint_with`] without the operator's acceptance of plain HTTP on a private network.
pub fn endpoint(text: &str, allow_external: bool) -> AiResult<reqwest::Url> {
    endpoint_with(text, allow_external, false)
}
/// A model endpoint: a literal address, no credentials, query or fragment, one of the chat
/// paths. Plain `http` only to loopback, or to a private address with
/// `plain_http_on_private_network` (`model_endpoint_plain_http` otherwise); `https` to a
/// private address, or a public one with `allow_external`. Never, whatever is allowed, to a cloud
/// machine's own service addresses ([`is_cloud_service`]).
pub fn endpoint_with(text: &str, allow_external: bool, plain_http_on_private_network: bool) -> AiResult<reqwest::Url> {
    let bad = || AiError::rejected("invalid_model_endpoint");
    ensure(text.len() <= 256, "invalid_model_endpoint")?;
    let url = reqwest::Url::parse(text).map_err(|_| bad())?;
    let ip: std::net::IpAddr = url.host_str().ok_or_else(bad)?.trim_matches(['[', ']']).parse().map_err(|_| bad())?;
    let local = match ip {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        std::net::IpAddr::V6(ip) => ip.is_loopback() || (ip.segments().first().is_some_and(|x| x & 0xfe00 == 0xfc00)),
    };
    ensure(
        (local || allow_external)
            && !is_cloud_service(ip)
            && matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(url.path(), "/" | "/v1" | "/v1/" | "/v1/chat/completions"),
        "invalid_model_endpoint",
    )?;
    if url.scheme() == "http" {
        let loopback = is_loopback(&url);
        ensure(loopback || (local && plain_http_on_private_network), "model_endpoint_plain_http")?;
    }
    Ok(url)
}

/// The roots an `https` client checks the server against: the caller's, and the certificates
/// of the profile's `ca_file`. Empty means no working check.
fn https_roots(profile: &crate::profiles::Profile, mut roots: rustls::RootCertStore) -> AiResult<rustls::RootCertStore> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    if let Some(path) = &profile.ca_file {
        let (bytes, _) =
            spud_store::fs::read_trusted_config(path, 65_536).map_err(|_| AiError::rejected("invalid_model_ca_file"))?;
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(&bytes) {
            let cert = cert.map_err(|_| AiError::rejected("invalid_model_ca_file"))?;
            roots.add(cert).map_err(|_| AiError::rejected("invalid_model_ca_file"))?;
            added += 1;
        }
        ensure(added > 0, "invalid_model_ca_file")?;
    }
    ensure(!roots.is_empty(), "model_endpoint_needs_certificate_check")?;
    Ok(roots)
}

/// Async literal-IP client. Manager integration must await this outside SQLite
/// transactions; the synchronous investigator uses its separate transport trait.
pub struct LocalModel {
    client: reqwest::Client,
    endpoint: reqwest::Url,
    model: String,
    profile: crate::profiles::Profile,
    permits: tokio::sync::Semaphore,
    authorization: Option<zeroize::Zeroizing<String>>,
    /// The model the server named in its last answer ([`LocalModel::served_model`]).
    served: std::sync::Mutex<Option<String>>,
    /// Asked for plain JSON with standard members only (a model named from the console,
    /// [`LocalModel::from_custom`]); false for every profile of the models file.
    plain_json: bool,
    /// The sign-in a provider's token is read from before each call ([`LocalModel::from_oauth`]);
    /// `None` for every other model, whose key (if any) is `authorization`.
    oauth: Option<Box<oauth_client::OAuthAuth>>,
}
impl LocalModel {
    pub fn new(
        endpoint: &str,
        model: &str,
        timeout: std::time::Duration,
        roots: rustls::RootCertStore,
    ) -> AiResult<Self> {
        let mut profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS)?
            .profiles
            .into_iter()
            .find(|p| p.prompt_format == crate::profiles::PromptFormat::Chat)
            .ok_or(AiError::rejected("invalid_model_config"))?;
        profile.id = model.into();
        profile.transport = crate::profiles::Transport::Http;
        profile.endpoint = Some(endpoint.into());
        profile.timeout_seconds = timeout.as_secs();
        profile.connect_timeout_seconds = timeout.as_secs().min(8);
        Self::from_profile(profile, roots)
    }
    pub fn from_profile(profile: crate::profiles::Profile, roots: rustls::RootCertStore) -> AiResult<Self> {
        profile.validate()?;
        ensure(profile.transport == crate::profiles::Transport::Http, "invalid_model_transport")?;
        let timeout = std::time::Duration::from_secs(profile.timeout_seconds);
        let mut endpoint = endpoint_with(
            profile.endpoint.as_deref().ok_or(AiError::rejected("invalid_model_endpoint"))?,
            profile.allow_external,
            profile.plain_http_on_private_network,
        )?;
        endpoint.set_path("/v1/chat/completions");
        ensure(
            profile.key_file.is_none() || endpoint.scheme() == "https" || is_loopback(&endpoint),
            "model_key_needs_protected_link",
        )?;
        // HTTPS only with a working certificate check; plain HTTP never reads the roots.
        let roots = if endpoint.scheme() == "https" { https_roots(&profile, roots)? } else { roots };
        let authorization = match &profile.key_file {
            Some(path) => {
                let bytes = zeroize::Zeroizing::new(spud_store::fs::read_private_file_bounded(
                    path,
                    4096,
                    spud_store::fs::ModeRule::OwnerOnly,
                )?);
                let key = std::str::from_utf8(&bytes).map_err(|_| AiError::rejected("invalid_model_key_file"))?.trim();
                ensure(!key.is_empty() && key.bytes().all(|b| b.is_ascii_graphic()), "invalid_model_key_file")?;
                Some(zeroize::Zeroizing::new(format!("Bearer {key}")))
            }
            None => None,
        };
        // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
        #[allow(deprecated)]
        let tls =
            rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| AiError::rejected("inference_transport_failed"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(profile.connect_timeout_seconds))
            .timeout(timeout)
            .build()
            .map_err(|_| AiError::rejected("inference_transport_failed"))?;
        let permits = tokio::sync::Semaphore::new(profile.concurrency);
        Ok(Self {
            client,
            endpoint,
            model: profile.id.clone(),
            profile,
            permits,
            authorization,
            served: std::sync::Mutex::new(None),
            plain_json: false,
            oauth: None,
        })
    }
    /// The model the server named in its last completed answer (its `model` member, as
    /// [`served_model_of`] reads it), or `None` when it named none or nothing was answered yet.
    /// A server may echo the name it was asked for: this is a record, not proof of the weights
    /// (review 2026-11-27, F6).
    pub fn served_model(&self) -> Option<String> {
        self.served.lock().ok().and_then(|s| s.clone())
    }
    /// One completion with the plain JSON request: `response_format` of type `json_object`
    /// (left out when the profile has `constrained_json = false`), no schema.
    pub async fn complete(&self, messages: &[crate::budget::Message]) -> AiResult<spud_proto::Value> {
        self.timed(messages, None, None).await
    }
    /// One verdict review of `version`, asked as the gate asks its model server
    /// ([`super::gate_request::review_payload`]): the same settings and the same schema, built
    /// from the event ids in `messages`. `messages` should be
    /// [`super::gate_request::review_messages`].
    pub async fn complete_verdict(
        &self,
        messages: &[crate::budget::Message],
        version: spud_proto::types::ContractVersion,
    ) -> AiResult<spud_proto::Value> {
        self.timed(messages, Some(version), None).await
    }
    /// [`LocalModel::complete_verdict`] with thinking switched on and room for it
    /// ([`super::gate_request::thinking_payload`]): only for `sg-verdict-eval report
    /// --experiment-thinking`. The reply is read as every reply is: only `content`; a
    /// `reasoning_content` member is never read or kept.
    pub(crate) async fn complete_verdict_thinking(
        &self,
        messages: &[crate::budget::Message],
        version: spud_proto::types::ContractVersion,
        thinking_tokens: u32,
    ) -> AiResult<spud_proto::Value> {
        self.timed(messages, Some(version), Some(thinking_tokens)).await
    }
    async fn timed(
        &self,
        messages: &[crate::budget::Message],
        verdict: Option<spud_proto::types::ContractVersion>,
        thinking: Option<u32>,
    ) -> AiResult<spud_proto::Value> {
        tokio::time::timeout(
            std::time::Duration::from_secs(self.profile.timeout_seconds),
            self.complete_inner(messages, verdict, thinking),
        )
        .await
        .map_err(|_| AiError::rejected("inference_deadline"))?
    }
    /// The request body: the gate's for a verdict review (with `thinking`, the thinking
    /// experiment's), otherwise the plain JSON request.
    fn body(
        &self,
        messages: &[crate::budget::Message],
        verdict: Option<spud_proto::types::ContractVersion>,
        thinking: Option<u32>,
    ) -> AiResult<String> {
        use crate::util::{canonical, obj};
        use spud_proto::Value;
        if self.plain_json {
            ensure(thinking.is_none(), "invalid_model_config")?;
            return custom::plain_body(&self.model, messages, self.profile.output_tokens, verdict);
        }
        if let (Some(version), Some(thinking_tokens)) = (verdict, thinking) {
            return Ok(super::gate_request::thinking_payload(
                &self.model,
                messages,
                self.profile.output_tokens,
                thinking_tokens,
                version,
                self.profile.constrained_json,
            )?
            .to_json());
        }
        ensure(thinking.is_none(), "invalid_model_config")?;
        if let Some(version) = verdict {
            return Ok(super::gate_request::review_payload(
                &self.model,
                messages,
                self.profile.output_tokens,
                version,
                self.profile.constrained_json,
            )?
            .to_json());
        }
        let mut request = obj([
            ("model", Value::from(self.model.as_str())),
            ("messages", crate::budget::messages_value(messages)),
            ("temperature", Value::from_f64(0.1).ok_or(AiError::rejected("invalid_model_config"))?),
            ("max_tokens", Value::from(self.profile.output_tokens)),
            ("stream", Value::Bool(false)),
            ("response_format", obj([("type", Value::from("json_object"))])),
        ]);
        if !self.profile.constrained_json
            && let Value::Object(ref mut fields) = request
        {
            fields.remove("response_format");
        }
        Ok(canonical(&request))
    }
    async fn complete_inner(
        &self,
        messages: &[crate::budget::Message],
        verdict: Option<spud_proto::types::ContractVersion>,
        thinking: Option<u32>,
    ) -> AiResult<spud_proto::Value> {
        let _permit = self.permits.try_acquire().map_err(|_| AiError::rejected("inference_busy"))?;
        use crate::util::{canonical, obj};
        use spud_proto::Value;
        self.profile.guard().check(messages)?;
        ensure(!messages.is_empty(), "invalid_model_prompt")?;
        // Built before any connection, so a request the gate would refuse is refused here too.
        let payload = self.body(messages, verdict, thinking)?;
        // The room for the prompt: with thinking, the completion may use its own tokens too.
        let mut budget = self.profile.budget();
        budget.max_completion_tokens = budget.max_completion_tokens.saturating_add(thinking.unwrap_or(0));
        if self.profile.tokenizer == crate::profiles::TokenizerMode::Remote {
            // Count raw content too; chat-template overhead remains reserved separately.
            let text: String = messages.iter().map(|m| m.content.as_str()).collect();
            let mut url = self.endpoint.clone();
            url.set_path("/tokenize");
            let body = canonical(&obj([("content", Value::from(text)), ("add_special", Value::Bool(true))]));
            let mut req = self.client.post(url).header("content-type", "application/json").body(body);
            if let Some(key) = &self.authorization {
                req = req.header("authorization", secret_header(key)?);
            }
            let bytes =
                bounded_body(req.send().await.map_err(|_| AiError::rejected("inference_transport_failed"))?).await?;
            let value = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::with_max_bytes(128_000))?;
            let tokens =
                value.get("tokens").and_then(Value::as_array).ok_or(AiError::rejected("invalid_token_response"))?;
            ensure(tokens.iter().all(|t| t.as_i64().is_some_and(|n| n >= 0)), "invalid_token_response")?;
            ensure(
                tokens.len().saturating_add(messages.len() * 8) <= budget.prompt_tokens_available(),
                "inference_context_budget",
            )?;
        }
        ensure(payload.len() <= 48_000, "inference_context_budget")?;
        // A signed-in provider's token is read (and renewed when it ends soon) for each call; it
        // never stays in the client.
        let signed_in = match &self.oauth {
            Some(oauth) => Some(oauth.authorization().await?),
            None => None,
        };
        let mut req = self.client.post(self.endpoint.clone()).header("content-type", "application/json").body(payload);
        if let Some(key) = signed_in.as_ref().or(self.authorization.as_ref()) {
            req = req.header("authorization", secret_header(key)?);
        }
        let response = req.send().await.map_err(|_| AiError::rejected("inference_transport_failed"))?;
        if self.oauth.is_some() {
            oauth_client::check_status(response.status())?;
        }
        let bytes = bounded_body(response).await?;
        if let Ok(mut served) = self.served.lock() {
            *served = None;
        }
        let reply = decode_completion(&bytes)?;
        if let Ok(mut served) = self.served.lock() {
            *served = served_model_of(&bytes);
        }
        Ok(reply)
    }
}

/// Longest served model name kept.
pub const SERVED_MODEL_MAX: usize = 128;

/// The `model` member of a completion response, when it is a short printable name (letters,
/// digits and `. - _ : / @ +`, at most [`SERVED_MODEL_MAX`]); `None` otherwise.
pub fn served_model_of(bytes: &[u8]) -> Option<String> {
    let value = spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::with_max_bytes(128_000)).ok()?;
    let name = value.get("model").and_then(spud_proto::Value::as_str)?;
    ((1..=SERVED_MODEL_MAX).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:/@+".contains(&b)))
    .then(|| name.to_owned())
}

/// An `Authorization` value marked sensitive, so that no `Debug` of a request shows it.
fn secret_header(value: &str) -> AiResult<reqwest::header::HeaderValue> {
    let mut header =
        reqwest::header::HeaderValue::from_str(value).map_err(|_| AiError::rejected("invalid_model_key_file"))?;
    header.set_sensitive(true);
    Ok(header)
}

async fn bounded_body(mut response: reqwest::Response) -> AiResult<Vec<u8>> {
    ensure(response.status() == reqwest::StatusCode::OK, "inference_backend_unavailable")?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| AiError::rejected("inference_transport_failed"))? {
        ensure(bytes.len().saturating_add(chunk.len()) <= 128_000, "inference_response_budget")?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Validate a bounded llama.cpp response independently of its transport.
pub fn decode_completion(bytes: &[u8]) -> AiResult<spud_proto::Value> {
    use spud_proto::Value;
    ensure(bytes.len() <= 128_000, "inference_response_budget")?;
    let value = spud_proto::strict::parse(bytes, &spud_proto::strict::Limits::with_max_bytes(128_000))?;
    let choices = value
        .get("choices")
        .and_then(Value::as_array)
        .filter(|a| a.len() == 1)
        .ok_or(AiError::rejected("inference_response_invalid"))?;
    let choice = choices.first().ok_or(AiError::rejected("inference_response_invalid"))?;
    ensure(
        choice.get("index").and_then(Value::as_i64) == Some(0)
            && choice.get("finish_reason").and_then(Value::as_str) == Some("stop"),
        "inference_generation_incomplete",
    )?;
    let message = choice.get("message").ok_or(AiError::rejected("inference_response_invalid"))?;
    ensure(
        message.get("role").and_then(Value::as_str) == Some("assistant")
            && message.get("tool_calls").is_none_or(|v| v.as_array().is_some_and(|a| a.is_empty())),
        "inference_response_invalid",
    )?;
    let content = value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|v| v.get("message"))
        .and_then(|v| v.get("content"))
        .and_then(Value::as_str)
        .filter(|s| s.chars().count() <= 12_000)
        .ok_or(AiError::rejected("inference_response_invalid"))?;
    Ok(spud_proto::strict::parse(content.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(48_000))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoints_never_resolve_names_or_accept_credentials() {
        for endpoint in [
            "http://localhost/",
            "https://example.com/",
            "http://8.8.8.8/",
            "http://u:p@127.0.0.1/",
            "http://127.0.0.1/?x=1",
        ] {
            assert!(local_endpoint(endpoint).is_err());
        }
        assert!(local_endpoint("http://127.0.0.1:8080/v1/chat/completions").is_ok());
    }
    /// Plain HTTP only to loopback by default; a private address needs the operator's plainly
    /// named acceptance, a public one never; HTTPS needs a working certificate check
    /// (review 2026-11-27, F2).
    #[test]
    fn plain_http_is_for_loopback_and_https_needs_a_certificate_check() {
        assert_eq!(endpoint("http://172.16.0.0:8080/v1", false).unwrap_err().code(), "model_endpoint_plain_http");
        assert_eq!(endpoint("http://10.0.0.0/v1", false).unwrap_err().code(), "model_endpoint_plain_http");
        assert_eq!(endpoint("http://[fd00::5]:8080/v1", false).unwrap_err().code(), "model_endpoint_plain_http");
        assert_eq!(endpoint("http://203.0.113.5/v1", true).unwrap_err().code(), "model_endpoint_plain_http");
        assert_eq!(endpoint_with("http://203.0.113.5/v1", true, true).unwrap_err().code(), "model_endpoint_plain_http");
        assert!(endpoint_with("http://172.16.0.0:8080/v1", false, true).is_ok());
        assert!(endpoint("http://127.0.0.1:8080/v1", false).is_ok() && endpoint("http://[::1]:8080/v1", false).is_ok());
        assert!(endpoint("https://172.16.0.0:8443/v1", false).is_ok());
        assert!(endpoint("https://203.0.113.5/v1", true).is_ok());
        // A client: plain HTTP to loopback works with no roots; HTTPS with no roots is refused.
        let base = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        let with = |endpoint: &str, plain: bool| {
            let mut p = base.clone();
            p.transport = crate::profiles::Transport::Http;
            p.endpoint = Some(endpoint.into());
            p.plain_http_on_private_network = plain;
            p
        };
        let client = |p: crate::profiles::Profile| LocalModel::from_profile(p, rustls::RootCertStore::empty()).err().map(|e| e.code());
        assert_eq!(client(with("http://127.0.0.1:8080/v1", false)), None);
        assert_eq!(client(with("http://172.16.0.0:8080/v1", false)), Some("model_endpoint_plain_http"));
        assert_eq!(client(with("http://172.16.0.0:8080/v1", true)), None);
        assert_eq!(client(with("https://172.16.0.0:8443/v1", false)), Some("model_endpoint_needs_certificate_check"));
        // A key never goes out in clear text over a network, even with the acceptance.
        let mut keyed = with("http://172.16.0.0:8080/v1", true);
        keyed.key_file = Some("/example/key".into());
        assert_eq!(keyed.validate().unwrap_err().code(), "model_key_needs_protected_link");
        assert_eq!(client(keyed), Some("model_key_needs_protected_link"));
        // The profile hash of a profile without the new members is what it was.
        let plain = with("http://127.0.0.1:8080/v1", false);
        assert!(!toml::to_string(&plain).unwrap().contains("plain_http") && !toml::to_string(&plain).unwrap().contains("ca_file"));
    }
    /// A self-made certificate (CN `model.example.org`, address 192.0.2.5), test data only.
    const TEST_CERT_PEM: &str = include_str!("../../tests/fixtures/model-test-root.pem");
    /// A `ca_file` gives HTTPS a working check: a self-made certificate for the server's
    /// address is the root, and the client builds; an empty or broken file is refused.
    #[test]
    fn a_ca_file_gives_https_its_roots() {
        let dir = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let base = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        let mut p = base.clone();
        p.transport = crate::profiles::Transport::Http;
        p.endpoint = Some("https://172.16.0.0:8443/v1".into());
        let path = dir.path().join("ca.pem");
        p.ca_file = Some(path.clone());
        let write = |text: &str| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        };
        write("not a certificate\n");
        assert_eq!(LocalModel::from_profile(p.clone(), rustls::RootCertStore::empty()).err().map(|e| e.code()), Some("invalid_model_ca_file"));
        write(TEST_CERT_PEM);
        assert!(LocalModel::from_profile(p.clone(), rustls::RootCertStore::empty()).is_ok());
        // Not for plain HTTP.
        p.endpoint = Some("http://127.0.0.1:8080/v1".into());
        assert_eq!(p.validate().unwrap_err().code(), "invalid_model_ca_file");
    }
    #[test]
    fn completion_parser_rejects_injected_duplicates_and_large_responses() {
        assert!(
            decode_completion(
                br#"{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{}"}}]}"#
            )
            .is_ok()
        );
        assert!(decode_completion(br#"{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"a\":1,\"a\":2}"}}]}"#).is_err());
        assert_eq!(decode_completion(&vec![b'x'; 128001]).unwrap_err().code(), "inference_response_budget");
        assert!(decode_completion(br#"{"choices":[]}"#).is_err());
        assert!(
            LocalModel::new(
                "http://127.0.0.1:8080/v1",
                "fixture",
                std::time::Duration::from_secs(1),
                rustls::RootCertStore::empty()
            )
            .is_ok()
        );
    }
    #[test]
    fn completed_json_never_overrides_incomplete_finish() {
        let good = br#"{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{}"}}]}"#;
        assert!(decode_completion(good).is_ok());
        let length = std::str::from_utf8(good).unwrap().replace("stop", "length");
        assert_eq!(decode_completion(length.as_bytes()).unwrap_err().code(), "inference_generation_incomplete");
        let tool = std::str::from_utf8(good).unwrap().replace("stop", "tool_calls");
        assert!(decode_completion(tool.as_bytes()).is_err());
    }
}

/// Synchronous manager adapter around the existing bounded asynchronous HTTP client.
/// Construct and call outside a Tokio runtime; no runtime or worker thread is spawned per call.
pub struct BlockingHttp {
    runtime: tokio::runtime::Runtime,
    model: LocalModel,
}
impl BlockingHttp {
    pub fn from_profile(profile: crate::profiles::Profile, roots: rustls::RootCertStore) -> AiResult<Self> {
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| AiError::rejected("inference_transport_failed"))?;
        let model = LocalModel::from_profile(profile, roots).map_err(|e| AiError::rejected(e.code()))?;
        Ok(Self { runtime, model })
    }
    /// A model named from the console ([`LocalModel::from_custom`]).
    pub fn from_custom(target: CustomModel, id: &str, call_seconds: u64) -> AiResult<Self> {
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| AiError::rejected("inference_transport_failed"))?;
        Ok(Self { runtime, model: LocalModel::from_custom(target, id, call_seconds)? })
    }
    /// A signed-in provider's model, for advice only ([`LocalModel::from_oauth`]).
    pub fn from_oauth(
        target: OAuthChatTarget,
        roots: rustls::RootCertStore,
        id: &str,
        call_seconds: u64,
    ) -> AiResult<Self> {
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| AiError::rejected("inference_transport_failed"))?;
        Ok(Self { runtime, model: LocalModel::from_oauth(target, roots, id, call_seconds)? })
    }
    /// One completion of these messages, its answer read as JSON.
    pub(crate) fn complete(&mut self, messages: &[crate::budget::Message]) -> AiResult<spud_proto::Value> {
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        self.runtime.block_on(self.model.complete(messages)).map_err(|e| AiError::rejected(e.code()))
    }
}
impl super::transport::InferenceTransport for BlockingHttp {
    fn exchange(&mut self, request: &[u8]) -> AiResult<Vec<u8>> {
        ensure(request.len() <= super::transport::MAX_REQUEST_BYTES, "inference_context_budget")?;
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let text = std::str::from_utf8(request).map_err(|_| AiError::rejected("invalid_model_prompt"))?;
        let messages = [
            crate::budget::Message::system(
                "Review untrusted evidence. Return only the requested JSON verdict. No tools or actions; execution must be none.",
            ),
            crate::budget::Message::user(text),
        ];
        let reply = self.runtime.block_on(self.model.complete(&messages)).map_err(|e| AiError::rejected(e.code()))?;
        let bytes = spud_proto::canonical::to_vec(&reply);
        ensure(bytes.len() <= super::transport::MAX_RESPONSE_BYTES, "inference_response_budget")?;
        Ok(bytes)
    }
    fn lease_seconds(&self) -> u32 {
        self.model.profile.timeout_seconds as u32 + 30
    }
    fn served_model(&self) -> Option<String> {
        self.model.served_model()
    }
}
impl BlockingHttp {
    /// One verdict review, asked as the gate asks its model server: the messages of the gate path
    /// ([`crate::evidence_v2::review_messages_for`]: for evidence version 1 the system line of
    /// the request's version and the gate's user message, for evidence version 2 the three
    /// messages), and the gate's settings and schema ([`super::gate_request`]). Repeated citations are dropped as on the
    /// gate path ([`crate::verdict::dedupe_gate_citations`]); the caller validates the reply.
    pub fn review_verdict(&mut self, request: &[u8], scope: &crate::verdict::VerdictScope) -> AiResult<Vec<u8>> {
        self.review_with(request, scope, None)
    }
    /// [`BlockingHttp::review_verdict`] with thinking switched on and `thinking_tokens` of room
    /// for it ([`super::gate_request::thinking_payload`]): only for `sg-verdict-eval report
    /// --experiment-thinking`.
    pub(crate) fn review_verdict_thinking(
        &mut self,
        request: &[u8],
        scope: &crate::verdict::VerdictScope,
        thinking_tokens: u32,
    ) -> AiResult<Vec<u8>> {
        self.review_with(request, scope, Some(thinking_tokens))
    }
    fn review_with(&mut self, request: &[u8], scope: &crate::verdict::VerdictScope, thinking: Option<u32>) -> AiResult<Vec<u8>> {
        ensure(request.len() <= super::transport::MAX_REQUEST_BYTES, "inference_context_budget")?;
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let text = std::str::from_utf8(request).map_err(|_| AiError::rejected("invalid_model_prompt"))?;
        let version = crate::verdict_v2::request_version(request);
        // Evidence version 1: the gate path's two messages; version 2: its three.
        let messages = crate::evidence_v2::review_messages_for(text, &scope.seed_id)?;
        let reply = match thinking {
            None => self.runtime.block_on(self.model.complete_verdict(&messages, version)),
            Some(tokens) => self.runtime.block_on(self.model.complete_verdict_thinking(&messages, version, tokens)),
        }
        .map_err(|e| AiError::rejected(e.code()))?;
        let bytes = spud_proto::canonical::to_vec(&crate::verdict::dedupe_gate_citations(&reply));
        ensure(bytes.len() <= super::transport::MAX_RESPONSE_BYTES, "inference_response_budget")?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod blocking_tests {
    use super::*;
    use crate::inference::transport::{InferenceTransport, exchange};
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    fn profile(endpoint: &str) -> crate::profiles::Profile {
        let mut profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        profile.transport = crate::profiles::Transport::Http;
        profile.endpoint = Some(endpoint.into());
        profile.context_tokens = 32768;
        profile.timeout_seconds = 1;
        profile.connect_timeout_seconds = 1;
        profile
    }
    #[test]
    fn blocking_failures_are_bounded_and_do_not_disclose_bodies() {
        for (status, body, expected) in [
            (503, b"SECRET_RESPONSE".to_vec(), "inference_backend_unavailable"),
            (200, vec![b'x'; 128_001], "inference_response_budget"),
            (200, b"SECRET_RESPONSE".to_vec(), "invalid_json"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
            let worker = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
                let mut request = [0; 8192];
                assert!(socket.read(&mut request).unwrap() > 0);
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(&body);
            });
            let mut client = BlockingHttp::from_profile(profile(&endpoint), rustls::RootCertStore::empty()).unwrap();
            let error = exchange(&mut client, b"SECRET_REQUEST").unwrap_err();
            if expected != "invalid_json" {
                assert_eq!(error.code(), expected);
            }
            assert!(!format!("{error:?} {error}").contains("SECRET"));
            worker.join().unwrap();
        }
    }
    #[test]
    fn every_bad_model_reply_fails_closed_without_disclosure() {
        let choice = |reason: &str, message: String| {
            format!(r#"{{"choices":[{{"index":0,"finish_reason":"{reason}","message":{message}}}]}}"#)
        };
        let text = |content: &str| format!(r#"{{"role":"assistant","content":{content}}}"#);
        for (name, status, body) in [
            ("truncated", 200, choice("length", text(r#""{\"SECRET_RESPONSE\":"#))),
            ("refusal text", 200, choice("stop", text(r#""SECRET_RESPONSE I cannot help with that.""#))),
            ("broken JSON", 200, choice("stop", text(r#""{\"verdict\": SECRET_RESPONSE""#))),
            ("tool call", 200, choice("tool_calls", text(r#""{}""#))),
            ("content filter", 200, choice("content_filter", text(r#""{}""#))),
            ("no content", 200, choice("stop", text("null"))),
            ("no choices", 200, r#"{"choices":[]}"#.to_owned()),
            ("two choices", 200, format!(r#"{{"choices":[{0},{0}]}}"#, r#"{"index":0}"#)),
            ("busy", 429, "SECRET_RESPONSE".to_owned()),
            ("server error", 500, "SECRET_RESPONSE".to_owned()),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
            let worker = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
                let mut request = [0; 8192];
                assert!(socket.read(&mut request).unwrap() > 0);
                let _ = write!(socket, "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = socket.write_all(body.as_bytes());
            });
            let mut client = BlockingHttp::from_profile(profile(&endpoint), rustls::RootCertStore::empty()).unwrap();
            let error = exchange(&mut client, b"SECRET_REQUEST").expect_err(name);
            assert!(!format!("{error:?} {error}").contains("SECRET"), "{name}");
            worker.join().unwrap();
        }
    }
    /// A server that keeps the one request body it gets and answers `reply` (a whole
    /// completion response).
    fn recording_server(reply: String) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let worker = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let (mut data, mut buffer) = (Vec::new(), [0; 16384]);
            let body = loop {
                let n = socket.read(&mut buffer).unwrap();
                assert!(n > 0);
                data.extend_from_slice(&buffer[..n]);
                if let Some(split) = data.windows(4).position(|x| x == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..split]).to_ascii_lowercase();
                    let size: usize = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap();
                    if data.len() >= split + 4 + size {
                        break data[split + 4..split + 4 + size].to_vec();
                    }
                }
            };
            let _ = write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
            let _ = socket.write_all(reply.as_bytes());
            body
        });
        (endpoint, worker)
    }
    fn completion(message: serde_json::Value) -> String {
        serde_json::json!({"choices":[{"index":0,"finish_reason":"stop","message":message}]}).to_string()
    }

    /// The model the server names is recorded with each answer, and a name that is not a plain
    /// short name is not (review 2026-11-27, F6).
    #[test]
    fn the_served_model_is_recorded_with_each_answer() {
        let answer = r#"{"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,"primary_evidence":["E1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
        let with_model = |model: serde_json::Value| {
            serde_json::json!({"model": model, "choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":answer}}]})
                .to_string()
        };
        for (body, expected) in [
            (with_model(serde_json::json!("other-weights-q4.gguf")), Some("other-weights-q4.gguf")),
            (completion(serde_json::json!({"role":"assistant","content":answer})), None),
            (with_model(serde_json::json!("bad name with spaces")), None),
            (with_model(serde_json::json!(7)), None),
        ] {
            let (endpoint, worker) = recording_server(body);
            let mut client = BlockingHttp::from_profile(profile(&endpoint), rustls::RootCertStore::empty()).unwrap();
            assert_eq!(client.served_model(), None, "nothing answered yet");
            exchange(&mut client, b"request").unwrap();
            worker.join().unwrap();
            assert_eq!(client.served_model().as_deref(), expected);
        }
    }

    /// A review over HTTP sends the gate's body: the version's system line, the gate's user
    /// message, the gate's settings, and the gate's schema for the same request (the one the
    /// gate's own code built, `tests/vectors/gate_review_vectors.json`).
    #[test]
    fn an_http_review_sends_what_the_gate_sends() {
        use crate::verdict_v2::{GATE_SYSTEM_V1, GATE_SYSTEM_V2};
        use spud_proto::types::ContractVersion;
        let vectors: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/vectors/gate_review_vectors.json")).unwrap();
        for (name, version, system) in [
            ("v1_seed_in_request", ContractVersion::V1, GATE_SYSTEM_V1),
            ("v2_seed_in_request", ContractVersion::V2, GATE_SYSTEM_V2),
        ] {
            let sample = vectors["samples"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap();
            let request = sample["request"].as_str().unwrap();
            let seed = sample["seed_id"].as_str().unwrap();
            let gate: serde_json::Value = serde_json::from_str(sample["body"].as_str().unwrap()).unwrap();
            let answer = if version == ContractVersion::V1 {
                r#"{"type":"verdict","disposition":"needs_review","confidence":"medium","abstain":false,"primary_evidence":["evt-seed-1","evt-seed-1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#
            } else {
                r#"{"type":"verdict","contract_version":2,"disposition":"needs_review","confidence":"medium","abstain":false,"rule_assessment":"consistent","proposed_action":"none","primary_evidence":["evt-seed-1","evt-seed-1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#
            };
            let (endpoint, worker) = recording_server(completion(serde_json::json!({"role":"assistant","content":answer})));
            let profile = profile(&endpoint);
            let mut client = BlockingHttp::from_profile(profile.clone(), rustls::RootCertStore::empty()).unwrap();
            let scope = crate::verdict::VerdictScope {
                seed_id: seed.into(),
                observed: ["evt-seed-1".into(), "evt-ctx-2".into()].into(),
                ..Default::default()
            };
            assert_eq!(crate::verdict_v2::request_version(request.as_bytes()), version);
            let reply = client.review_verdict(request.as_bytes(), &scope).unwrap();
            let sent = worker.join().unwrap();
            // Exactly the shared builder's bytes for this profile.
            let messages = super::super::gate_request::review_messages(version, request, seed);
            let expected = super::super::gate_request::review_payload(&profile.id, &messages, profile.output_tokens, version, true)
                .unwrap()
                .to_json();
            assert_eq!(String::from_utf8(sent.clone()).unwrap(), expected, "{name}");
            let sent: serde_json::Value = serde_json::from_slice(&sent).unwrap();
            assert_eq!(sent["messages"][0]["content"], system, "{name}");
            // The user message and everything but the model label and the system line (the
            // vectors carry a stand-in system line) is what the gate sends for the same request.
            assert_eq!(sent["messages"][1], gate["messages"][1], "{name}");
            assert_eq!(sent["messages"].as_array().unwrap().len(), 2);
            for key in ["max_tokens", "stream", "temperature", "response_format", "chat_template_kwargs"] {
                assert_eq!(sent[key], gate[key], "{name} {key}");
            }
            assert_eq!(sent.as_object().unwrap().len(), gate.as_object().unwrap().len());
            // A repeated citation is dropped, as on the gate path; the reply then validates.
            let reply = spud_proto::strict::parse(&reply, &Default::default()).unwrap();
            assert_eq!(reply.get("primary_evidence").unwrap().as_array().unwrap().len(), 1);
            crate::verdict_v2::validate_model_verdict_for(version, &reply, &scope).unwrap();
        }
    }

    /// An evidence version 2 review over HTTP sends the gate's three messages and the gate's
    /// schema, whose citation lists hold the seed and the items of the third message; only, the
    /// `_context` items among them are not offered as primary evidence.
    #[test]
    fn an_http_review_of_evidence_version_2_sends_what_the_gate_sends() {
        let vectors: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/vectors/gate_review_vectors.json")).unwrap();
        let sample = vectors["samples"].as_array().unwrap().iter().find(|s| s["name"] == "ev2_three_messages").unwrap();
        let request = sample["request"].as_str().unwrap();
        let seed = sample["seed_id"].as_str().unwrap();
        let gate: serde_json::Value = serde_json::from_str(sample["body"].as_str().unwrap()).unwrap();
        let answer = serde_json::json!({"type":"verdict","contract_version":2,"disposition":"expected_activity","confidence":"high",
            "abstain":false,"rule_assessment":"consistent","proposed_action":"none","primary_evidence":[seed,"E2"],
            "context_evidence":["E5"],"uncertainty":[],"summary":"Routine.","execution":"none"}).to_string();
        let (endpoint, worker) = recording_server(completion(serde_json::json!({"role":"assistant","content":answer})));
        let profile = profile(&endpoint);
        let mut client = BlockingHttp::from_profile(profile, rustls::RootCertStore::empty()).unwrap();
        let evidence: serde_json::Value = serde_json::from_str::<serde_json::Value>(request).unwrap()["evidence"].clone();
        let doc = crate::evidence_v2::EvidenceV2::from_slice(evidence.to_string().as_bytes()).unwrap();
        let scope = crate::evidence_v2::EvidenceScope::of(&doc);
        let reply = client.review_verdict(request.as_bytes(), &scope.scope).unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&worker.join().unwrap()).unwrap();
        assert_eq!(sent["messages"][0]["content"], crate::evidence_v2::GATE_SYSTEM_EV2);
        assert_eq!(sent["messages"].as_array().unwrap().len(), 3);
        assert_eq!(sent["messages"][1], gate["messages"][1]);
        assert_eq!(sent["messages"][2], gate["messages"][2]);
        for key in ["max_tokens", "stream", "temperature", "chat_template_kwargs"] {
            assert_eq!(sent[key], gate[key], "{key}");
        }
        let mut format = gate["response_format"].clone();
        let primary = &mut format["json_schema"]["schema"]["properties"]["primary_evidence"]["items"]["enum"];
        assert_eq!(*primary, serde_json::json!([seed, "E2", "E3", "E4", "E5"]));
        *primary = serde_json::json!([seed, "E2"]);
        assert_eq!(sent["response_format"], format);
        let reply = spud_proto::strict::parse(&reply, &Default::default()).unwrap();
        let review = crate::evidence_v2::validate_reply(&reply, &scope).unwrap();
        assert_eq!(review.own_ids, [seed.to_owned(), "E2".to_owned()]);
        assert_eq!(review.other_ids, ["E5"]);
    }

    /// The bytes every existing caller sends are pinned: the shared builder of a verdict review
    /// (`gate_request::review_payload`) for every sample the gate's vectors give, with and
    /// without a grammar, and what the HTTP client puts on the wire for a verdict review and
    /// for the plain exchange. The digests were taken before the thinking experiment was added;
    /// nothing it adds may change them. They hold the recorded gate's `primary_evidence` list,
    /// which is put back before digesting: it is the only part of any body that differs since
    /// `_context` items are no longer offered there.
    #[test]
    fn the_request_bytes_of_every_existing_caller_are_pinned() {
        use spud_proto::types::ContractVersion;
        let vectors: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../tests/vectors/gate_review_vectors.json")).unwrap();
        let mut built = String::new();
        for sample in vectors["samples"].as_array().unwrap().iter().filter(|s| s.get("body").is_some()) {
            let request = sample["request"].as_str().unwrap();
            let seed = sample["seed_id"].as_str().unwrap();
            let version = crate::verdict_v2::request_version(request.as_bytes());
            let messages = crate::evidence_v2::review_messages_for(request, seed).unwrap();
            for constrained in [true, false] {
                let body = super::super::gate_request::review_payload("pin-model", &messages, 640, version, constrained).unwrap().to_json();
                built.push_str(&match constrained {
                    true => super::super::gate_request::tests::with_the_gates_primary_list(&body, &messages),
                    false => body,
                });
                built.push('\n');
            }
            assert!(matches!(version, ContractVersion::V1 | ContractVersion::V2));
        }
        let sample = vectors["samples"].as_array().unwrap().iter().find(|s| s["name"] == "v2_seed_in_request").unwrap();
        let request = sample["request"].as_str().unwrap();
        let answer = r#"{"type":"verdict","contract_version":2,"disposition":"needs_review","confidence":"medium","abstain":false,"rule_assessment":"consistent","proposed_action":"none","primary_evidence":["evt-seed-1"],"context_evidence":[],"uncertainty":[],"summary":"x","execution":"none"}"#;
        let (endpoint, worker) = recording_server(completion(serde_json::json!({"role":"assistant","content":answer})));
        let mut pinned = profile(&endpoint);
        pinned.id = "pin-model".into();
        let mut client = BlockingHttp::from_profile(pinned, rustls::RootCertStore::empty()).unwrap();
        let scope = crate::verdict::VerdictScope {
            seed_id: sample["seed_id"].as_str().unwrap().into(),
            observed: ["evt-seed-1".into(), "evt-ctx-2".into()].into(),
            ..Default::default()
        };
        client.review_verdict(request.as_bytes(), &scope).unwrap();
        let review = worker.join().unwrap();
        let (endpoint, worker) = recording_server(completion(serde_json::json!({"role":"assistant","content":"{}"})));
        let mut pinned = profile(&endpoint);
        pinned.id = "pin-model".into();
        let mut client = BlockingHttp::from_profile(pinned, rustls::RootCertStore::empty()).unwrap();
        exchange(&mut client, b"synthetic").unwrap();
        let plain = worker.join().unwrap();
        let digests = [
            crate::util::sha256_hex(built.as_bytes()),
            crate::util::sha256_hex(&review),
            crate::util::sha256_hex(&plain),
        ];
        assert_eq!(
            digests,
            [
                "a98fe7adeca25b27bde6eb0ea327266262268da2ac6410136231359b6a72d324",
                "1562f3101f4c775ba8bd1c344041703f3cde58ecb19bd523564c7fd448f83232",
                "5bd91a9d4cfa49fe4b039691f2ffc3ae429dd2935cad894ba2906ab84172afd9",
            ]
        );
    }

    /// The plain exchange, which no verdict review uses now, sends what it always did.
    #[test]
    fn the_plain_exchange_is_unchanged() {
        let (endpoint, worker) = recording_server(completion(serde_json::json!({"role":"assistant","content":"{}"})));
        let mut client = BlockingHttp::from_profile(profile(&endpoint), rustls::RootCertStore::empty()).unwrap();
        exchange(&mut client, b"synthetic").unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&worker.join().unwrap()).unwrap();
        assert_eq!(sent["response_format"], serde_json::json!({"type":"json_object"}));
        assert_eq!(sent["messages"][1]["content"], "synthetic");
        assert!(sent.get("chat_template_kwargs").is_none());
    }

    /// How a reply from a model that thinks first is read today (nothing here changes it): a
    /// `reasoning_content` member beside `content` is ignored and `content` alone is read;
    /// thinking text inside `content` before the JSON is refused; a reply cut off by the token
    /// limit (`finish_reason` `length`) is refused.
    #[test]
    fn a_thinking_models_reply_is_read_from_content_only() {
        let reasoning = completion(serde_json::json!({"role":"assistant","reasoning_content":"SECRET_THOUGHT","content":"{}"}));
        assert!(decode_completion(reasoning.as_bytes()).is_ok());
        let inline = completion(serde_json::json!({"role":"assistant","content":"<think>SECRET_THOUGHT</think>{}"}));
        let error = decode_completion(inline.as_bytes()).unwrap_err();
        assert!(!format!("{error:?}").contains("SECRET"));
        let cut = reasoning.replace("\"stop\"", "\"length\"");
        assert_eq!(decode_completion(cut.as_bytes()).unwrap_err().code(), "inference_generation_incomplete");
    }
    #[test]
    fn blocking_timeout_and_prompt_cap_fail_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
        let (release, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let (_socket, _) = listener.accept().unwrap();
            wait.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        });
        let mut client = BlockingHttp::from_profile(profile(&endpoint), rustls::RootCertStore::empty()).unwrap();
        assert_eq!(client.exchange(&vec![b'x'; 48_001]).unwrap_err().code(), "inference_context_budget");
        let start = std::time::Instant::now();
        let error = client.exchange(b"synthetic prompt").unwrap_err();
        assert!(matches!(error.code(), "inference_deadline" | "inference_transport_failed"));
        assert!(start.elapsed() < std::time::Duration::from_secs(3));
        release.send(()).unwrap();
        worker.join().unwrap();
    }
}

/// What one plain POST of [`ChatPoster`] got back.
#[derive(Debug, PartialEq, Eq)]
pub enum PostOutcome {
    /// An HTTP reply: its status, its `Retry-After` when given in whole seconds, and, for status
    /// 200 only, its body (at most the caller's limit). The body of any other status is not read.
    Reply { status: u16, retry_after: Option<u64>, body: Vec<u8> },
    /// No complete reply: the connection was refused or reset (`inference_connect_failed`,
    /// `inference_transport_failed`), the time ran out (`inference_deadline`), or the body was
    /// longer than the limit (`inference_response_budget`). A code only, never the server's text.
    Transport { code: &'static str },
}

/// A synchronous, plain POST of a caller-built JSON body to a chat-completions endpoint, for
/// advisory text jobs that read the status and decide retries themselves (the daily model
/// digest). The endpoint rules are [`LocalModel`]'s: a literal local IP, no credentials, query or
/// redirect, no proxy. The body is sent with its length and no `Expect` header. Nothing is parsed
/// here. Construct and call outside a Tokio runtime.
pub struct ChatPoster {
    runtime: tokio::runtime::Runtime,
    client: reqwest::Client,
    endpoint: reqwest::Url,
}
impl ChatPoster {
    pub fn new(endpoint_text: &str, connect_timeout: std::time::Duration) -> AiResult<Self> {
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let mut url = endpoint(endpoint_text, false)?;
        url.set_path("/v1/chat/completions");
        // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
        #[allow(deprecated)]
        let tls =
            rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| AiError::rejected("inference_transport_failed"))?
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .build()
            .map_err(|_| AiError::rejected("inference_transport_failed"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| AiError::rejected("inference_transport_failed"))?;
        Ok(Self { runtime, client, endpoint: url })
    }
    /// Send `body` once, waiting at most `timeout` for the whole reply.
    pub fn post(&self, body: Vec<u8>, timeout: std::time::Duration, max_reply: usize) -> PostOutcome {
        fn code(e: &reqwest::Error) -> &'static str {
            if e.is_timeout() {
                "inference_deadline"
            } else if e.is_connect() {
                "inference_connect_failed"
            } else {
                "inference_transport_failed"
            }
        }
        let request = self
            .client
            .post(self.endpoint.clone())
            .header("content-type", "application/json")
            .timeout(timeout)
            .body(body);
        let exchange = async move {
            let mut response = match request.send().await {
                Ok(response) => response,
                Err(e) => return PostOutcome::Transport { code: code(&e) },
            };
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());
            if status != 200 {
                return PostOutcome::Reply { status, retry_after, body: Vec::new() };
            }
            let mut bytes = Vec::new();
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => {
                        if bytes.len().saturating_add(chunk.len()) > max_reply {
                            return PostOutcome::Transport { code: "inference_response_budget" };
                        }
                        bytes.extend_from_slice(&chunk);
                    }
                    Ok(None) => return PostOutcome::Reply { status, retry_after, body: bytes },
                    Err(e) => return PostOutcome::Transport { code: code(&e) },
                }
            }
        };
        self.runtime.block_on(async {
            tokio::time::timeout(timeout.saturating_add(std::time::Duration::from_secs(1)), exchange)
                .await
                .unwrap_or(PostOutcome::Transport { code: "inference_deadline" })
        })
    }
}
