//! A provider's model asked with the owner's sign-in ([`crate::oauth`]): the token comes from the
//! token store before each call, renewed there when it ends soon, and goes out only to that
//! provider's own `api_base`. **For advice only.**
//!
//! | What | How |
//! |---|---|
//! | Where | the provider's `api_base` + `/chat/completions`: `https` to a public host ([`crate::oauth::validate_oauth_url`]); a name is checked again when it is looked up |
//! | The connection | TLS 1.3 against the caller's roots and the provider's `ca_file` (never none), no proxy, no redirect followed, time limits, a largest answer |
//! | The token | read from [`OAuthTokenStore`] for each call; [`OAuthClient::refresh_token_if_needed`] renews it first when it ends within [`crate::oauth::REFRESH_SKEW_SECS`]; sent as a sensitive `Authorization: Bearer` header from a wiped buffer |
//! | Signed out | no request at all: `oauth_not_signed_in`, or `oauth_sign_in_again` once only the owner can renew it |
//! | Authority | none: the profile is [`Mode::Shadow`] with the [`TokenizerMode::Conservative`] count (nothing is sent anywhere else), and the binding's `execution_authority` must be `none` |
//!
//! No `Debug`, error or record here holds a token: errors are fixed codes.
use super::{AiError, AiResult, LocalModel, ensure};
use crate::oauth::{
    EXECUTION_AUTHORITY, OAuthClient, OAuthModelBinding, OAuthProvider, OAuthTokenStore, RefreshOutcome, validate_oauth_url,
};
use crate::outbound::{self, Reach};
use crate::profiles::{Mode, Profile, TokenizerMode};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// The model of a provider the owner signed in to.
pub struct OAuthChatTarget {
    /// The provider, from [`crate::oauth::OAuthProvidersConfig::catalog`].
    pub provider: OAuthProvider,
    /// Where its tokens are kept.
    pub store: Arc<OAuthTokenStore>,
    /// The model's name at the provider ([`super::custom::is_model_name`]).
    pub model: String,
}

impl fmt::Debug for OAuthChatTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthChatTarget")
            .field("provider", &self.provider.id())
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

/// The profile a signed-in provider's model runs under: the console's own
/// ([`super::custom::custom_profile`]), held to advice only: in shadow, and counted here
/// ([`TokenizerMode::Conservative`]), so that nothing but the chat request is ever sent.
pub fn oauth_profile(id: &str, call_seconds: u64) -> AiResult<Profile> {
    let mut profile = super::custom::custom_profile(id, call_seconds)?;
    profile.mode = Mode::Shadow;
    profile.tokenizer = TokenizerMode::Conservative;
    profile.key_file = None;
    profile.validate()?;
    advice_only(&profile)?;
    Ok(profile)
}

/// Refused unless the profile can only advise.
fn advice_only(profile: &Profile) -> AiResult<()> {
    ensure(
        profile.mode == Mode::Shadow && profile.tokenizer == TokenizerMode::Conservative && profile.key_file.is_none(),
        "oauth_model_not_advisory",
    )
}

/// What a call reads the token through.
pub(crate) struct OAuthAuth {
    client: OAuthClient,
    store: Arc<OAuthTokenStore>,
    /// The provider's `api_base`: a token is sent to nothing else.
    api_base: String,
    /// Seconds since 1970 (a test's own clock in tests).
    pub(crate) clock: fn() -> i64,
}

impl fmt::Debug for OAuthAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthAuth").field("provider", &self.client.provider().id()).finish_non_exhaustive()
    }
}

fn system_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Refused unless a binding is for advice only and for this `api_base`.
pub fn check_binding(binding: &OAuthModelBinding, api_base: &str) -> AiResult<()> {
    ensure(binding.execution_authority() == "none", "oauth_model_not_advisory")?;
    ensure(binding.api_base() == api_base, "oauth_wrong_api_base")
}

impl OAuthAuth {
    /// The `Authorization` value for one call: the token in the store, renewed first when it ends
    /// soon. Fails closed: signed out, ended, or a renewal that failed sends nothing.
    pub(crate) async fn authorization(&self) -> AiResult<Zeroizing<String>> {
        let now = (self.clock)();
        let tokens = match self.client.refresh_token_if_needed(&self.store, now).await? {
            RefreshOutcome::Valid(tokens) | RefreshOutcome::Refreshed(tokens) => tokens,
            RefreshOutcome::NotSignedIn => return Err(AiError::rejected("oauth_not_signed_in")),
            RefreshOutcome::SignInAgain => return Err(AiError::rejected("oauth_sign_in_again")),
        };
        // A token that cannot be renewed is used only while it still holds.
        ensure(tokens.expires_at().is_none_or(|end| now < end), "oauth_sign_in_again")?;
        let binding = self.client.provider().bind(&tokens)?;
        check_binding(&binding, &self.api_base)?;
        Ok(binding.authorization())
    }
}

/// What a provider's answer to a call says before its body is read: a refused token is not a
/// provider that is down, and a redirect is never followed.
pub(crate) fn check_status(status: reqwest::StatusCode) -> AiResult<()> {
    match status.as_u16() {
        200 => Ok(()),
        300..=399 => Err(AiError::rejected("model_endpoint_redirects")),
        401 | 403 => Err(AiError::rejected("oauth_token_refused")),
        429 => Err(AiError::rejected("inference_rate_limited")),
        _ => Err(AiError::rejected("inference_backend_unavailable")),
    }
}

impl LocalModel {
    /// A signed-in provider's model, for advice only. Checked here: the provider's `api_base`
    /// (held to what every OAuth endpoint is), the model's name, and a working certificate check.
    /// Nothing is sent until a call, and nothing at all without a token in the store.
    pub fn from_oauth(target: OAuthChatTarget, roots: rustls::RootCertStore, id: &str, call_seconds: u64) -> AiResult<Self> {
        let OAuthChatTarget { provider, store, model } = target;
        ensure(super::custom::is_model_name(&model), "invalid_model_name")?;
        let api_base = provider.api_base().ok_or(AiError::rejected("oauth_api_base_missing"))?.to_owned();
        let base = validate_oauth_url(&api_base, provider.url_use())?;
        ensure(base.query().is_none(), "invalid_oauth_url")?;
        // One slash between the base and the path, whether or not the base ends with one.
        let endpoint = validate_oauth_url(&format!("{}/chat/completions", api_base.trim_end_matches('/')), provider.url_use())?;
        let profile = oauth_profile(id, call_seconds)?;
        let trusted = outbound::trust_roots(roots.clone(), provider.ca_file())?;
        ensure(!trusted.is_empty(), "oauth_needs_certificate_check")?;
        let http = outbound::client(trusted, Reach::Public, Duration::from_secs(profile.timeout_seconds))?;
        // The caller's roots: the client adds the provider's `ca_file` itself, once.
        let client = OAuthClient::new(provider, roots)?;
        Ok(Self {
            client: http,
            endpoint,
            model,
            permits: tokio::sync::Semaphore::new(profile.concurrency),
            profile,
            authorization: None,
            served: std::sync::Mutex::new(None),
            plain_json: true,
            oauth: Some(Box::new(OAuthAuth { client, store, api_base, clock: system_now })),
        })
    }

    /// Whether this model can only advise: in shadow, counted here, and, when signed in through a
    /// provider, under a binding with no authority.
    pub fn advice_only(&self) -> bool {
        match &self.oauth {
            Some(_) => advice_only(&self.profile).is_ok(),
            None => self.profile.mode == Mode::Shadow,
        }
    }

    /// `none`: no model asked through this client may act.
    pub const fn execution_authority(&self) -> &'static str {
        EXECUTION_AUTHORITY
    }
}

#[cfg(test)]
#[path = "oauth_client_tests.rs"]
mod tests;
