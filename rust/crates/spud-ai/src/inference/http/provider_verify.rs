//! Bounded discovery and connection checks. Construct a new connection whenever
//! the endpoint, account, team, key, context override or sign-in changes. A cache
//! belongs to one such connection and cannot be transferred to its replacement.
//! Call outside database transactions. Discovery never runs a model.
//!
//! Use [`ProviderConnection::new`] for a key or a local server and
//! [`ProviderConnection::from_oauth`] for a refreshed account. Check a candidate
//! with [`verify_provider_connection`] before replacing a saved setup. Drop the
//! connection on sign-out and reconstruct it on every change. Use
//! [`ProviderConnection::cached_models`] for a picker and show its stale flag.
use super::{AiError, AiResult, custom, ensure};
use crate::error::reject;
use crate::oauth::{OAuthProvider, OAuthTokens, OAuthUrlUse, validate_oauth_url};
use crate::outbound::{self, Reach};
use crate::provider_catalog::{AuthMethod, KeyVerifyMode, PROVIDERS, ProviderCategory, ProviderFields, provider};
use reqwest::{Client, Url, header::HeaderValue};
use serde::Serialize;
use spud_proto::{Value, strict};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "provider_verify_tests.rs"]
mod tests;

const TIMEOUT: Duration = Duration::from_secs(8);
pub const MAX_DISCOVERY_BYTES: usize = 512 * 1024;
pub const MAX_MODELS: usize = 256;
pub const MODEL_LIST_TTL: Duration = Duration::from_secs(300);
const BAD: &str = "invalid_model_list";
const BLOCKED: &str = "ssrf_blocked";
const HTTP: &str = "http_error";
const TLS: &str = "tls_error";
const LARGE: &str = "model_list_too_large";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DiscoveredModel {
    pub id: String,
    pub display_name: String,
    pub context_window: Option<u32>,
    pub supports_reasoning: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum VerifyOutcome {
    Verified { discovered_models: Vec<DiscoveredModel>, latency_ms: u64 },
    VerifiedNoModelList { latency_ms: u64 },
    RejectedInvalidKey,
    RejectedPermissionOrQuota,
    RateLimited,
    UnverifiableUntilFirstCall,
}

impl VerifyOutcome {
    pub fn message(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "The provider returned a model list.",
            Self::VerifiedNoModelList { .. } => {
                "The server has no model list. Enter a model ID. This response cannot confirm the key."
            }
            Self::RejectedInvalidKey => "The provider rejected this key.",
            Self::RejectedPermissionOrQuota => "The key lacks permission or the account needs credit or quota.",
            Self::RateLimited => "The provider is rate limiting requests. Try again later.",
            Self::UnverifiableUntilFirstCall => "The model list is public. Only a model call can confirm this key.",
        }
    }
}

/// Both switches default to off. A local preset can never reach a public destination.
/// Private servers must be literal addresses over TLS, except for loopback.
#[derive(Default, Clone, Copy, Debug)]
pub struct NetworkAccess {
    pub allow_external: bool,
    pub allow_lan: bool,
}

/// No Debug or Serialize: this value owns the credential. All destinations are
/// derived from a static preset or a checked operator configuration.
pub struct ProviderConnection {
    id: &'static str,
    mode: KeyVerifyMode,
    base: Url,
    check: Option<Url>,
    external: bool,
    key: Option<Zeroizing<String>>,
    team: Option<String>,
    context: Option<u32>,
    client: Client,
    expires: Option<Instant>,
    cache: ModelListCache,
}

fn public_url(text: &str) -> AiResult<Url> {
    let url = validate_oauth_url(text, OAuthUrlUse::Endpoint).map_err(|_| AiError::rejected(BLOCKED))?;
    if let Some(ip) = outbound::literal_host(&url) {
        ensure(custom::is_public_address(ip), BLOCKED)?;
    }
    Ok(url)
}

fn destination(text: &str, category: ProviderCategory, access: NetworkAccess) -> AiResult<(Url, bool)> {
    let url = outbound::plain_url(text).ok_or(AiError::rejected(BLOCKED))?;
    if matches!(category, ProviderCategory::LocalServer | ProviderCategory::Custom) {
        if outbound::is_this_machine(&url) && matches!(url.scheme(), "http" | "https") {
            return Ok((url, false));
        }
        if let Some(ip) = outbound::literal_host(&url) {
            let private = match ip {
                std::net::IpAddr::V4(v4) => v4.is_private(),
                std::net::IpAddr::V6(v6) => v6.is_unique_local(),
            };
            if private {
                ensure(
                    access.allow_lan
                        && url.scheme() == "https"
                        && outbound::address_ok(ip, Reach::Anywhere)
                        && !super::is_cloud_service(ip),
                    BLOCKED,
                )?;
                return Ok((url, false));
            }
        }
        ensure(category == ProviderCategory::Custom, BLOCKED)?;
    }
    ensure(access.allow_external, BLOCKED)?;
    Ok((public_url(text)?, true))
}

fn transport(roots: rustls::RootCertStore, base: &Url, external: bool) -> AiResult<Client> {
    ensure(!roots.is_empty() || (base.scheme() == "http" && outbound::is_this_machine(base)), TLS)?;
    let reach = if external { Reach::Public } else { Reach::Anywhere };
    outbound::client(roots, reach, TIMEOUT).map_err(|_| AiError::rejected(TLS))
}

impl ProviderConnection {
    /// Keys are raw values, without a Bearer prefix. For Vertex use an externally
    /// minted access token. Private-key documents are never accepted or stored here.
    pub fn new(
        id: &str,
        fields: &ProviderFields,
        key: Option<Zeroizing<String>>,
        access: NetworkAccess,
        roots: rustls::RootCertStore,
    ) -> AiResult<Self> {
        let spec = provider(id)?;
        ensure(spec.auth_methods.contains(&AuthMethod::ApiKey), "oauth_sign_in_required")?;
        if let Some(secret) = key.as_ref() {
            ensure(custom::is_model_key(secret) && !secret.starts_with('{'), "invalid_provider_key")?;
        } else {
            ensure(
                matches!(spec.category, ProviderCategory::LocalServer | ProviderCategory::Custom),
                "provider_key_required",
            )?;
        }
        let (base, external) = destination(&spec.resolve_base_url(fields)?, spec.category, access)?;
        let check = spec.verification_url(fields).map(|url| public_url(&url)).transpose()?;
        let client = transport(roots, &base, external)?;
        Ok(Self {
            id: spec.id,
            mode: spec.verify_mode,
            base,
            check,
            external,
            key,
            team: fields.get("team").cloned(),
            context: fields.get("context_window_override").and_then(|v| v.parse().ok()),
            client,
            expires: None,
            cache: ModelListCache::default(),
        })
    }

    /// Pass tokens from refresh_token_if_needed. Never redirect an OAuth bearer
    /// to a key-check override or to a URL typed in the console.
    pub fn from_oauth(
        p: &OAuthProvider,
        tokens: &OAuthTokens,
        fields: &ProviderFields,
        now: i64,
        access: NetworkAccess,
        roots: rustls::RootCertStore,
    ) -> AiResult<Self> {
        ensure(access.allow_external, BLOCKED)?;
        ensure(p.is_ready(), "oauth_client_id_missing")?;
        let binding = p.bind(tokens)?;
        let base = public_url(binding.api_base())?;
        let id = PROVIDERS.iter().find(|s| s.oauth_id == Some(p.id())).map_or("custom_oauth", |s| s.id);
        if id == "vercel" {
            ensure(provider(id)?.resolve_base_url(fields)? == binding.api_base(), "oauth_wrong_api_base")?;
        } else {
            ensure(fields.is_empty(), "invalid_provider_field")?;
        }
        let expires = if let Some(end) = binding.expires_at() {
            ensure(end > now, "oauth_sign_in_again")?;
            Some(
                Instant::now()
                    .checked_add(Duration::from_secs(end.saturating_sub(now) as u64))
                    .ok_or(AiError::rejected("oauth_sign_in_again"))?,
            )
        } else {
            None
        };
        let client = transport(outbound::trust_roots(roots, p.ca_file())?, &base, true)?;
        let authorization = binding.authorization();
        let key = authorization.strip_prefix("Bearer ").ok_or(AiError::rejected("invalid_provider_key"))?;
        Ok(Self {
            id,
            mode: KeyVerifyMode::OAuthSession,
            base,
            check: None,
            external: true,
            key: Some(Zeroizing::new(key.to_owned())),
            team: fields.get("team").cloned(),
            context: None,
            client,
            expires,
            cache: ModelListCache::default(),
        })
    }

    pub fn leaves_local_network(&self) -> bool {
        self.external
    }

    fn current(&self) -> AiResult<()> {
        ensure(self.expires.is_none_or(|end| Instant::now() < end), "oauth_sign_in_again")
    }

    fn route(&self, suffix: &str) -> Url {
        let mut url = self.base.clone();
        url.set_path(&format!("{}{suffix}", self.base.path().trim_end_matches('/')));
        url
    }

    fn origin_route(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        url.set_path(path);
        url
    }

    fn authorize(&self, mut request: reqwest::RequestBuilder) -> AiResult<reqwest::RequestBuilder> {
        if let Some(key) = &self.key {
            let (name, value) = match self.id {
                "anthropic" => {
                    request = request.header("anthropic-version", "2023-06-01");
                    ("x-api-key", key.clone())
                }
                "azure" => ("api-key", key.clone()),
                _ => ("authorization", Zeroizing::new(format!("Bearer {}", key.as_str()))),
            };
            let mut header = HeaderValue::from_str(&value).map_err(|_| AiError::rejected("invalid_provider_key"))?;
            header.set_sensitive(true);
            request = request.header(name, header);
        }
        if let Some(team) = &self.team {
            request = request.header("x-vercel-ai-gateway-team", team);
        }
        Ok(request.header("accept", "application/json"))
    }

    async fn fetch(&self, request: reqwest::RequestBuilder) -> AiResult<Reply> {
        self.current()?;
        let response = self.authorize(request)?.send().await.map_err(transport_error)?;
        let status = response.status().as_u16();
        if status != 200 {
            return Ok(Reply { status, body: None });
        }
        let body = outbound::bounded_body(response, MAX_DISCOVERY_BYTES, HTTP, LARGE).await?;
        let limits = strict::Limits {
            max_container_items: 8192,
            max_total_values: 65536,
            ..strict::Limits::with_max_bytes(MAX_DISCOVERY_BYTES).max_depth(24)
        };
        let parsed = strict::parse(&body, &limits).map_err(|_| AiError::rejected(BAD))?;
        Ok(Reply { status, body: Some(parsed) })
    }

    /// Ollama's per-model details are fetched only for a selected model. This
    /// avoids a separate request for every row in the list.
    pub async fn ollama_details(&self, id: &str) -> AiResult<DiscoveredModel> {
        ensure(self.mode == KeyVerifyMode::OllamaTags && custom::is_model_name(id), "invalid_model_name")?;
        let body = serde_json::to_vec(&serde_json::json!({"model":id})).map_err(|_| AiError::rejected(BAD))?;
        let request =
            self.client.post(self.origin_route("/api/show")).header("content-type", "application/json").body(body);
        let reply = within(self.fetch(request)).await?;
        let value = reply.value(self.mode)?;
        ensure(value.as_object().is_some() && value.get("error").is_none(), BAD)?;
        let mut model = model_info(id, value, self.context);
        self.check_label(&model.id, &model.display_name, BAD)?;
        if model.context_window.is_none() {
            model.context_window = value.get("model_info").and_then(Value::as_object).and_then(|map| {
                map.iter().filter(|(k, _)| k.ends_with(".context_length")).find_map(|(_, v)| window(v))
            });
        }
        Ok(model)
    }

    fn check_label(&self, id: &str, name: &str, code: &'static str) -> AiResult<()> {
        ensure(!self.key.as_ref().is_some_and(|key| reveals(key, id) || reveals(key, name)), code)
    }

    /// Explicit invalidation also covers sign-out before the connection is dropped.
    pub fn invalidate_cache(&mut self) {
        self.cache.invalidate();
    }

    pub async fn cached_models(&mut self) -> AiResult<ModelList> {
        if let Err(error) = self.current() {
            self.invalidate_cache();
            return Err(error);
        }
        if let Some(list) = self.cache.fresh() {
            return Ok(list);
        }
        let result = discover_models(self).await;
        // A slow failure can outlive the sign-in: no stale list for an expired session.
        if let Err(error) = self.current() {
            self.invalidate_cache();
            return Err(error);
        }
        self.cache.update(result)
    }
}

struct Reply {
    status: u16,
    body: Option<Value>,
}
impl Reply {
    fn value(&self, mode: KeyVerifyMode) -> AiResult<&Value> {
        if let Some(reason) = status_outcome(mode, self.status, false, 0)? {
            return reject(reason.failure_code());
        }
        self.body.as_ref().ok_or(AiError::rejected(BAD))
    }
}

async fn within<T>(future: impl Future<Output = AiResult<T>>) -> AiResult<T> {
    tokio::time::timeout(TIMEOUT, future).await.map_err(|_| AiError::rejected("timeout"))?
}

fn transport_error(error: reqwest::Error) -> AiError {
    use std::error::Error;
    if error.is_timeout() {
        return AiError::rejected("timeout");
    }
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.downcast_ref::<rustls::Error>().is_some() {
            return AiError::rejected(TLS);
        }
        if cause.to_string() == "address_not_allowed" {
            return AiError::rejected(BLOCKED);
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.get_ref().is_some_and(|e| e.is::<rustls::Error>())
        {
            return AiError::rejected(TLS);
        }
        source = cause.source();
    }
    AiError::rejected(HTTP)
}

fn status_outcome(mode: KeyVerifyMode, status: u16, models: bool, latency_ms: u64) -> AiResult<Option<VerifyOutcome>> {
    use VerifyOutcome::*;
    Ok(Some(match status {
        200 => return Ok(None),
        400 if mode == KeyVerifyMode::ModelsEndpointReject400 => RejectedInvalidKey,
        401 => RejectedInvalidKey,
        403 => RejectedPermissionOrQuota,
        404 if models => VerifiedNoModelList { latency_ms },
        429 => RateLimited,
        408 => return reject("timeout"),
        500..=599 => return reject("provider_unavailable"),
        _ => return reject(HTTP),
    }))
}

impl VerifyOutcome {
    fn failure_code(&self) -> &'static str {
        match self {
            Self::RejectedInvalidKey => "provider_invalid_key",
            Self::RejectedPermissionOrQuota => "provider_permission_or_quota",
            Self::RateLimited => "provider_rate_limited",
            Self::VerifiedNoModelList { .. } => "provider_no_model_list",
            Self::UnverifiableUntilFirstCall => "provider_first_call_only",
            Self::Verified { .. } => BAD,
        }
    }
}

/// A key check is deliberately independent of the cached picker. A public list
/// may be browsed, but its success can never turn into a key confirmation.
pub async fn verify_provider_connection(connection: &ProviderConnection) -> AiResult<VerifyOutcome> {
    // An ended sign-in is the same error on every route, before any shortcut answers.
    connection.current()?;
    if connection.mode == KeyVerifyMode::FirstCallOnly
        || (connection.mode == KeyVerifyMode::OAuthSession && session_check(connection) == SessionCheck::OtherSite)
    {
        return Ok(VerifyOutcome::UnverifiableUntilFirstCall);
    }
    within(list(connection, true)).await
}

pub async fn discover_models(connection: &ProviderConnection) -> AiResult<Vec<DiscoveredModel>> {
    match within(list(connection, false)).await? {
        VerifyOutcome::Verified { discovered_models, .. } => Ok(discovered_models),
        other => reject(other.failure_code()),
    }
}

/// How a signed-in session is confirmed. Its bearer never leaves the API base it
/// was issued for, so a catalog check on another site is never asked, and a
/// public model list never stands in for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionCheck {
    /// No catalog check: the model list answers for the session.
    ModelList,
    /// The catalog check lies below the API base, at this suffix.
    BelowBase(&'static str),
    /// The catalog check is on another site. Only a model call can confirm it.
    OtherSite,
}

fn session_check(c: &ProviderConnection) -> SessionCheck {
    let Some(spec) = PROVIDERS.iter().find(|s| s.id == c.id) else { return SessionCheck::ModelList };
    let Some(check) = spec.verify_url else { return SessionCheck::ModelList };
    match check.strip_prefix(spec.default_base_url) {
        Some(suffix)
            if !spec.default_base_url.is_empty()
                && suffix.len() > 1
                && suffix.starts_with('/')
                && suffix.bytes().skip(1).all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) =>
        {
            SessionCheck::BelowBase(suffix)
        }
        _ => SessionCheck::OtherSite,
    }
}

async fn list(c: &ProviderConnection, verify: bool) -> AiResult<VerifyOutcome> {
    let start = Instant::now();
    let elapsed = || start.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
    let mut url = match c.mode {
        KeyVerifyMode::OllamaTags => c.origin_route("/api/tags"),
        KeyVerifyMode::LmStudioModels => c.origin_route("/api/v1/models"),
        KeyVerifyMode::OAuthSession if c.id == "github" && c.base.as_str() == "https://models.github.ai/inference" => {
            c.origin_route("/catalog/models")
        }
        _ => c.route("/models"),
    };
    let session = match session_check(c) {
        SessionCheck::BelowBase(suffix) if c.mode == KeyVerifyMode::OAuthSession => Some(c.route(suffix)),
        _ => None,
    };
    if let Some(check) = c.check.clone().or(session) {
        if c.check.is_some() && matches!(c.id, "opencode" | "opencode-go" | "bedrock") {
            url = check;
        } else if verify {
            let reply = c.fetch(c.client.get(check)).await?;
            if let Some(outcome) = status_outcome(c.mode, reply.status, false, elapsed())? {
                return Ok(outcome);
            }
            let data = reply.value(c.mode)?;
            ensure(
                data.as_object().is_some()
                    && data.get("error").is_none()
                    && data.get("success").and_then(Value::as_bool) != Some(false),
                "invalid_provider_reply",
            )?;
        }
    }
    let mut reply = c.fetch(c.client.get(url)).await?;
    let mut mode = c.mode;
    if mode == KeyVerifyMode::LmStudioModels && matches!(reply.status, 404 | 405) {
        reply = c.fetch(c.client.get(c.origin_route("/v1/models"))).await?;
        mode = KeyVerifyMode::ModelsEndpoint;
    }
    // From the preset, not the fallback: LM Studio's two lists both missing is an error.
    let optional = matches!(
        c.mode,
        KeyVerifyMode::ModelsEndpoint | KeyVerifyMode::ModelsEndpointReject400 | KeyVerifyMode::OAuthSession
    ) && !matches!(c.id, "github" | "bedrock" | "opencode" | "opencode-go");
    if let Some(outcome) = status_outcome(mode, reply.status, optional, elapsed())? {
        return Ok(outcome);
    }
    let discovered_models =
        parse_models(reply.value(mode)?, mode, c.id, c.context, c.key.as_ref().map(|k| k.as_str()))?;
    c.current()?;
    Ok(VerifyOutcome::Verified { discovered_models, latency_ms: elapsed() })
}

/// Shorter than this, a key is a local placeholder such as `test`, and a label
/// is refused only when it is that key. A longer key is refused anywhere in it.
const SHORT_KEY: usize = 8;

fn reveals(key: &str, label: &str) -> bool {
    if key.len() < SHORT_KEY { label == key } else { label.contains(key) }
}

fn window(v: &Value) -> Option<u32> {
    u32::try_from(v.as_u64()?).ok().filter(|n| *n > 0)
}

fn model_info(id: &str, item: &Value, context: Option<u32>) -> DiscoveredModel {
    let label = item.get("display_name").or_else(|| item.get("name")).and_then(Value::as_str).filter(|s| {
        !s.trim().is_empty()
            && s.len() <= 128
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b" ()[]-_./:+@".contains(&b))
    });
    let context_window = context.or_else(|| {
        ["context_length", "context_window", "max_context_length", "max_input_tokens"]
            .iter()
            .find_map(|key| item.get(key).and_then(window))
            .or_else(|| item.get("limits")?.get("max_input_tokens").and_then(window))
    });
    let capabilities = item.get("capabilities");
    let supports_reasoning =
        item.get("supports_reasoning").and_then(Value::as_bool) == Some(true)
            || item.get("thinking").and_then(Value::as_bool) == Some(true)
            || item.get("supported_efforts").or_else(|| item.get("thinking")).and_then(Value::as_array).is_some_and(
                |a| a.iter().any(|x| matches!(x.as_str(), Some("low" | "medium" | "high" | "xhigh" | "max"))),
            )
            || capabilities
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| matches!(v.as_str(), Some("thinking" | "reasoning"))))
            || capabilities.and_then(|v| v.get("reasoning")).is_some_and(|v| {
                v.as_bool() == Some(true) || v.get("options").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
            });
    DiscoveredModel {
        id: id.to_owned(),
        display_name: label.unwrap_or(id).to_owned(),
        context_window,
        supports_reasoning,
    }
}

fn parse_models(
    value: &Value,
    mode: KeyVerifyMode,
    provider_id: &str,
    context: Option<u32>,
    secret: Option<&str>,
) -> AiResult<Vec<DiscoveredModel>> {
    ensure(value.get("error").is_none(), BAD)?;
    let rows = match mode {
        KeyVerifyMode::OllamaTags | KeyVerifyMode::LmStudioModels => value.get("models"),
        _ if provider_id == "github" && value.as_array().is_some() => Some(value),
        _ => value.get("data"),
    }
    .and_then(Value::as_array)
    .ok_or(AiError::rejected(BAD))?;
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for row in rows {
        let key = match mode {
            KeyVerifyMode::OllamaTags => row.get("name"),
            KeyVerifyMode::LmStudioModels => row.get("key").or_else(|| row.get("id")),
            _ => row.get("id"),
        };
        let Some(id) = key.and_then(Value::as_str).filter(|id| custom::is_model_name(id)) else { continue };
        if !seen.insert(id) {
            continue;
        }
        let model = model_info(id, row, context);
        ensure(!secret.is_some_and(|key| reveals(key, &model.id) || reveals(key, &model.display_name)), BAD)?;
        result.push(model);
        if result.len() == MAX_MODELS {
            break;
        }
    }
    ensure(rows.is_empty() || !result.is_empty(), BAD)?;
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelList {
    pub models: Vec<DiscoveredModel>,
    pub stale: bool,
    pub refresh_error: Option<&'static str>,
}

/// Private storage on an immutable connection. Replacing a connection drops its
/// cache and key together. Cached results never count as verification.
#[derive(Default)]
pub struct ModelListCache {
    entry: Option<(Instant, Vec<DiscoveredModel>)>,
}

impl ModelListCache {
    pub fn invalidate(&mut self) {
        self.entry = None;
    }

    fn fresh(&self) -> Option<ModelList> {
        let (at, models) = self.entry.as_ref()?;
        (at.elapsed() < MODEL_LIST_TTL).then(|| ModelList { models: models.clone(), stale: false, refresh_error: None })
    }

    fn update(&mut self, result: AiResult<Vec<DiscoveredModel>>) -> AiResult<ModelList> {
        match result {
            Ok(models) => {
                self.entry = Some((Instant::now(), models.clone()));
                Ok(ModelList { models, stale: false, refresh_error: None })
            }
            Err(error) => {
                if matches!(error.code(), "timeout" | "provider_unavailable" | "provider_rate_limited" | HTTP)
                    && let Some((_, models)) = &self.entry
                {
                    return Ok(ModelList { models: models.clone(), stale: true, refresh_error: Some(error.code()) });
                }
                self.invalidate();
                Err(error)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Team {
    pub id: String,
    pub name: String,
}

impl ProviderConnection {
    /// Optional Vercel team picker. Keys and arbitrary operator providers can
    /// never be forwarded to the account service.
    pub async fn vercel_teams(&self) -> AiResult<Vec<Team>> {
        ensure(self.id == "vercel" && self.mode == KeyVerifyMode::OAuthSession, "oauth_wrong_provider")?;
        let url = public_url("https://api.vercel.com/v2/teams")?;
        let reply = within(self.fetch(self.client.get(url))).await?;
        self.teams(reply.value(self.mode)?)
    }

    fn teams(&self, reply: &Value) -> AiResult<Vec<Team>> {
        let rows = reply.get("teams").and_then(Value::as_array).ok_or(AiError::rejected("invalid_team_list"))?;
        let mut teams = Vec::new();
        for row in rows.iter().take(256) {
            let id = row.get("id").and_then(Value::as_str).ok_or(AiError::rejected("invalid_team_list"))?;
            ensure(
                (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
                "invalid_team_list",
            )?;
            let name = row
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.trim().is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                })
                .unwrap_or(id);
            self.check_label(id, name, "invalid_team_list")?;
            teams.push(Team { id: id.into(), name: name.into() });
        }
        Ok(teams)
    }
}
