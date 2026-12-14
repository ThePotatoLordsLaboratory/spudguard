//! Signing in to a model provider: the device code flow (RFC 8628) and the authorization code
//! flow with PKCE (RFC 7636), written from the standards and the providers' public documents.
//!
//! | Flow | How it goes |
//! |---|---|
//! | [`OAuthFlow::Pkce`] | [`PkceSession::start`], the owner's browser, [`OAuthClient::finish_pkce`] |
//! | [`OAuthFlow::Device`] | [`OAuthClient::start_device`], the owner types a short code, [`OAuthClient::poll_device_token`] |
//!
//! **No secret is built in.** A provider that wants a client id gets the operator's own, from
//! `oauth-providers.toml`. A client secret has no place in that file at all.
//!
//! **Advice only.** What comes of it is a token for asking a model ([`OAuthModelBinding`]). It
//! grants no authority to act: [`OAuthModelBinding::execution_authority`] is always `none`.
//!
//! **What is kept, and how.** Tokens are in one file per provider, `<provider>.oauth.json`, of
//! mode `0600` in a directory of mode `0700` ([`OAuthTokenStore`]). Tokens, verifiers and device
//! codes are wiped from memory when they are dropped, and no `Debug` here shows one. Errors are
//! fixed codes and repeat nothing a provider said.
//!
//! Nothing here reads a clock: every call takes the time, in seconds since 1970.

use crate::error::{AiError, AiResult, ensure, reject};
use crate::line_text::paragraph_ok;
use crate::outbound::{self, Reach};
use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use nix::fcntl::OFlag;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spud_store::fs as store_fs;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "oauth_tests.rs"]
mod sign_in_tests;
#[cfg(test)]
mod tests;

pub use crate::playbook_action::EXECUTION_AUTHORITY;

/// Largest answer read from a provider, in bytes.
pub const MAX_OAUTH_RESPONSE: usize = 64 * 1024;
/// How long the owner has to come back from the browser.
pub const PKCE_TTL_SECS: i64 = 600;
/// Most times a device code is asked about.
pub const MAX_DEVICE_POLLS: u32 = 200;
/// A token this close to its end is refreshed.
pub const REFRESH_SKEW_SECS: i64 = 120;
/// Most providers of the operator's own.
pub const MAX_CUSTOM_PROVIDERS: usize = 16;
/// File inside `model_keys_dir` where console-saved public OAuth app entries live (`0600`).
/// Never holds a client secret; merged over the read-only `oauth-providers.toml`.
pub const CONSOLE_OAUTH_APPS_FILE: &str = "oauth-apps.toml";
/// The built-in provider with the PKCE flow.
pub const OPENROUTER_PKCE: &str = "openrouter_pkce";
/// The built-in provider with the device code flow. It needs the operator's own client id.
pub const GITHUB_DEVICE: &str = "github_device";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest life a device code is given, whatever the provider says.
const MAX_DEVICE_SECS: i64 = 1800;
/// What RFC 8628 asks for where the provider names no interval, and how much `slow_down` adds.
const DEVICE_INTERVAL: i64 = 5;
const MAX_DEVICE_INTERVAL: i64 = 300;
const MAX_TOKEN: usize = 8192;
const MAX_CODE: usize = 2048;
const TOKEN_SCHEMA: &str = "spudguard.oauth-token.v1";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Room for OpenRouter's request, with every character of the longest code escaped.
const OPENROUTER_BODY: usize = MAX_CODE * 2 + 256;
/// What a sign-in puts in the authorization URL itself. A URL that brings its own could undo it:
/// of two, a provider may read the first.
const RESERVED_PARAMETERS: [&str; 9] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "callback_url",
    "resource",
];

// ---------------------------------------------------------------------------------------------
// URLs.
// ---------------------------------------------------------------------------------------------

/// What a URL is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthUrlUse {
    /// The provider's: the manager or the owner's browser goes there.
    Endpoint,
    /// This machine's own, where the owner's browser brings the answer back.
    RedirectUri,
    /// A test's own server on this machine. No such use exists outside of tests.
    #[cfg(test)]
    TestServer,
}

/// Check a URL: `https`, no user name, password or fragment, at most 512 bytes, and not to an
/// address that is private, link-local, multicast or no machine's. Plain `http` only for
/// [`OAuthUrlUse::RedirectUri`], and only to `127.0.0.1` or `[::1]`.
pub fn validate_oauth_url(text: &str, url_use: OAuthUrlUse) -> AiResult<reqwest::Url> {
    const BAD: &str = "invalid_oauth_url";
    let url = outbound::plain_url(text).ok_or(AiError::rejected(BAD))?;
    ensure(url.port() != Some(0), BAD)?;
    let here = match url_use {
        OAuthUrlUse::Endpoint => false,
        OAuthUrlUse::RedirectUri => true,
        #[cfg(test)]
        OAuthUrlUse::TestServer => true,
    };
    if here && url.scheme() == "http" && outbound::is_this_machine(&url) {
        return Ok(url);
    }
    ensure(url.scheme() == "https", BAD)?;
    match outbound::literal_host(&url) {
        Some(ip) => ensure(outbound::address_ok(ip, Reach::Public), BAD)?,
        None => {
            let host = url.host_str().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
            let last = host.rsplit('.').next().unwrap_or_default();
            let inside = matches!(last, "localhost" | "local" | "internal" | "lan" | "home" | "arpa");
            ensure(host.contains('.') && !inside, BAD)?;
        }
    }
    Ok(url)
}

// ---------------------------------------------------------------------------------------------
// Providers.
// ---------------------------------------------------------------------------------------------

/// How a provider signs the owner in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthFlow {
    /// The browser comes back with a code (RFC 7636, method `S256` only).
    Pkce,
    /// The owner types a short code at the provider (RFC 8628).
    Device,
}

/// `oauth-providers.toml` (or `oauth-apps.toml` in `model_keys_dir`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthProvidersConfig {
    /// Settings for built-in providers, and providers of the operator's own.
    #[serde(default)]
    pub providers: Vec<OAuthProviderConfig>,
}

/// One provider in `oauth-providers.toml`. For a built-in one, only `client_id`, `scopes`,
/// `api_base` and `ca_file` may be set: its name and its addresses are fixed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthProviderConfig {
    /// `[a-z0-9_-]{1,48}`.
    pub id: String,
    /// Plain name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// How it signs the owner in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<OAuthFlow>,
    /// The operator's own client id. It is no secret; a client secret is never used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Where the browser goes ([`OAuthFlow::Pkce`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    /// Where a device code comes from ([`OAuthFlow::Device`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_url: Option<String>,
    /// Where a token comes from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Where the provider's models are asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    /// Optional registered callback URL for [`OAuthFlow::Pkce`] (validated as a redirect URI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    /// Optional RFC 8707 resource indicator (e.g. `https://api.openai.com/v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// What is asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Additional exact HTTPS hosts for the verification links of a device flow.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_verification_hosts: Vec<String>,
    /// Certificates to trust besides the caller's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
}

/// Official, published OAuth / OIDC defaults for a catalog provider preset.
/// Never carries a client id or secret — the operator still supplies their own public client id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresetOAuthDefaults {
    pub flow: OAuthFlow,
    pub start_url: &'static str,
    pub token_url: &'static str,
    pub api_base: &'static str,
    pub resource: Option<&'static str>,
    pub default_scopes: &'static [&'static str],
    pub verification_hosts: &'static [&'static str],
    /// When true, the provider's endpoints cannot be redirected elsewhere.
    pub fixed_endpoints: bool,
}

/// Published OAuth / OIDC defaults for catalog presets that publish stable endpoints.
pub fn preset_oauth_defaults(id: &str, flow: OAuthFlow) -> Option<PresetOAuthDefaults> {
    match (id, flow) {
        ("chatgpt", OAuthFlow::Pkce) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Pkce,
            start_url: "https://auth.openai.com/api/accounts/authorize",
            token_url: "https://auth.openai.com/api/accounts/oauth/token",
            api_base: "https://api.openai.com/v1",
            resource: Some("https://api.openai.com/v1"),
            default_scopes: &[
                "openid",
                "profile",
                "email",
                "offline_access",
                "chatgpt.tokens.use.direct",
                "resource.invoke",
            ],
            verification_hosts: &[],
            fixed_endpoints: false,
        }),
        ("vercel", OAuthFlow::Device) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Device,
            start_url: "https://api.vercel.com/login/oauth/device-authorization",
            token_url: "https://api.vercel.com/login/oauth/token",
            api_base: "https://ai-gateway.vercel.sh/v1",
            resource: None,
            default_scopes: &[],
            verification_hosts: &["vercel.com"],
            fixed_endpoints: true,
        }),
        ("vercel", OAuthFlow::Pkce) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Pkce,
            start_url: "https://vercel.com/oauth/authorize",
            token_url: "https://api.vercel.com/login/oauth/token",
            api_base: "https://ai-gateway.vercel.sh/v1",
            resource: None,
            default_scopes: &["openid", "profile", "email", "offline_access"],
            verification_hosts: &[],
            fixed_endpoints: true,
        }),
        ("huggingface", OAuthFlow::Pkce) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Pkce,
            start_url: "https://huggingface.co/oauth/authorize",
            token_url: "https://huggingface.co/oauth/token",
            api_base: "https://router.huggingface.co/v1",
            resource: None,
            default_scopes: &["openid", "profile", "inference-api"],
            verification_hosts: &[],
            fixed_endpoints: false,
        }),
        ("huggingface", OAuthFlow::Device) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Device,
            start_url: "https://huggingface.co/oauth/device",
            token_url: "https://huggingface.co/oauth/token",
            api_base: "https://router.huggingface.co/v1",
            resource: None,
            default_scopes: &["openid", "profile", "inference-api"],
            verification_hosts: &[],
            fixed_endpoints: false,
        }),
        ("orcarouter", OAuthFlow::Pkce) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Pkce,
            start_url: "https://api.orcarouter.ai/auth",
            token_url: "https://api.orcarouter.ai/api/v1/auth/keys",
            api_base: "https://api.orcarouter.ai/v1",
            resource: None,
            default_scopes: &[],
            verification_hosts: &[],
            fixed_endpoints: false,
        }),
        ("gemini", OAuthFlow::Pkce) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Pkce,
            start_url: "https://accounts.google.com/o/oauth2/v2/auth",
            token_url: "https://oauth2.googleapis.com/token",
            api_base: "https://generativelanguage.googleapis.com/v1beta/openai",
            resource: None,
            default_scopes: &["openid", "https://www.googleapis.com/auth/generative-language"],
            verification_hosts: &[],
            fixed_endpoints: false,
        }),
        ("gemini", OAuthFlow::Device) => Some(PresetOAuthDefaults {
            flow: OAuthFlow::Device,
            start_url: "https://oauth2.googleapis.com/device/code",
            token_url: "https://oauth2.googleapis.com/token",
            api_base: "https://generativelanguage.googleapis.com/v1beta/openai",
            resource: None,
            default_scopes: &["openid", "https://www.googleapis.com/auth/generative-language"],
            verification_hosts: &["www.google.com", "google.com"],
            fixed_endpoints: false,
        }),
        _ => None,
    }
}

/// Default flow chosen for a catalog preset when `flow` is omitted in config.
fn default_preset_flow(config: &OAuthProviderConfig) -> OAuthFlow {
    if let Some(flow) = config.flow {
        return flow;
    }
    if config.device_authorization_url.is_some() && config.authorize_url.is_none() {
        return OAuthFlow::Device;
    }
    if config.authorize_url.is_some() && config.device_authorization_url.is_none() {
        return OAuthFlow::Pkce;
    }
    match config.id.as_str() {
        "vercel" => OAuthFlow::Device,
        "chatgpt" | "huggingface" | "orcarouter" | "gemini" => OAuthFlow::Pkce,
        _ => OAuthFlow::Device,
    }
}

impl OAuthProvidersConfig {
    /// Read the file's text. Nothing of it is in an error.
    pub fn parse(text: &str) -> AiResult<Self> {
        ensure(text.len() <= MAX_OAUTH_RESPONSE, "invalid_oauth_config")?;
        toml::from_str(text).map_err(|_| AiError::rejected("invalid_oauth_config"))
    }

    /// Serialize to bounded TOML. Never carries a secret because none is modeled here.
    pub fn to_toml(&self) -> AiResult<String> {
        let text = toml::to_string_pretty(self).map_err(|_| AiError::rejected("serialization_failed"))?;
        ensure(text.len() <= MAX_OAUTH_RESPONSE, "invalid_oauth_config")?;
        Ok(text)
    }

    /// Read the file. No file is no settings.
    pub fn load(path: &Path) -> AiResult<Self> {
        match store_fs::read_trusted_config(path, MAX_OAUTH_RESPONSE as u64) {
            Ok((bytes, _)) => {
                Self::parse(std::str::from_utf8(&bytes).map_err(|_| AiError::rejected("invalid_oauth_config"))?)
            }
            Err(spud_store::StoreError::Missing) => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Read the console-saved OAuth apps file (`oauth-apps.toml`) inside `model_keys_dir`.
    /// Must be owner-only (`0600`) inside a private (`0700`) directory; missing is empty.
    pub fn load_console_apps(keys_dir: &Path) -> AiResult<Self> {
        ensure(keys_dir.is_absolute(), "invalid_model_keys_dir")?;
        match store_fs::check_private_dir(keys_dir) {
            Ok(_) => {}
            Err(spud_store::StoreError::Missing) => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        }
        let path = keys_dir.join(CONSOLE_OAUTH_APPS_FILE);
        match store_fs::read_private_file_bounded(&path, MAX_OAUTH_RESPONSE as u64, store_fs::ModeRule::ExactlyOwnerRw)
        {
            Ok(bytes) => {
                Self::parse(std::str::from_utf8(&bytes).map_err(|_| AiError::rejected("invalid_oauth_config"))?)
            }
            Err(spud_store::StoreError::Missing) => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn merge_console_into(merged: &mut Self, console: &[OAuthProviderConfig]) -> AiResult<()> {
        for item in console {
            // Console-saved entries never supply a filesystem CA path.
            ensure(item.ca_file.is_none(), "invalid_ca_file")?;
            let mut item = item.clone();
            if let Some(existing) = merged.providers.iter_mut().find(|p| p.id == item.id) {
                item.ca_file = existing.ca_file.clone();
                *existing = item;
            } else {
                merged.providers.push(item);
            }
        }
        Ok(())
    }

    /// Merge read-only `static_file` (`oauth-providers.toml`) with console-saved apps in
    /// `keys_dir/oauth-apps.toml`. Console entries replace static entries of the same `id`
    /// while preserving any static `ca_file` (console UI never supplies filesystem CA paths).
    pub fn load_merged(static_file: Option<&Path>, keys_dir: Option<&Path>) -> AiResult<Self> {
        let mut merged = match static_file {
            Some(path) => Self::load(path)?,
            None => Self::default(),
        };
        let console = match keys_dir {
            Some(dir) => Self::load_console_apps(dir)?,
            None => Self::default(),
        };
        Self::merge_console_into(&mut merged, &console.providers)?;
        Ok(merged)
    }

    /// Validate and atomically save one public OAuth app entry into `keys_dir/oauth-apps.toml`,
    /// returning the refreshed full catalog. Fails closed before writing if anything is invalid.
    pub fn save_console_app(
        keys_dir: &Path,
        static_file: Option<&Path>,
        entry: OAuthProviderConfig,
    ) -> AiResult<Vec<OAuthProvider>> {
        ensure(keys_dir.is_absolute(), "invalid_model_keys_dir")?;
        ensure(entry.id != OPENROUTER_PKCE, "oauth_built_in_provider_is_fixed")?;
        ensure(entry.ca_file.is_none(), "invalid_ca_file")?;
        ensure(entry.client_id.is_some(), "oauth_client_id_missing")?;
        store_fs::ensure_private_dir(keys_dir)?;
        let saved_id = entry.id.clone();
        let mut console = Self::load_console_apps(keys_dir)?;
        if let Some(existing) = console.providers.iter_mut().find(|p| p.id == entry.id) {
            *existing = entry;
        } else {
            console.providers.push(entry);
        }
        // Validate the merged catalog before writing a single byte (including re-checking every
        // existing console entry for forbidden `ca_file`).
        let mut merged = match static_file {
            Some(path) => Self::load(path)?,
            None => Self::default(),
        };
        Self::merge_console_into(&mut merged, &console.providers)?;
        let catalog = merged.catalog()?;
        ensure(catalog.iter().any(|p| p.id() == saved_id && p.is_ready()), "oauth_endpoints_required")?;
        let text = console.to_toml()?;
        store_fs::write_private_file_atomic(&keys_dir.join(CONSOLE_OAUTH_APPS_FILE), text.as_bytes())?;
        Ok(catalog)
    }

    /// Every provider: the built-in ones, then the operator's own in the file's order.
    pub fn catalog(&self) -> AiResult<Vec<OAuthProvider>> {
        let mut all = built_in();
        let fixed = all.len();
        let mut custom = 0;
        for (place, config) in self.providers.iter().enumerate() {
            ensure(!self.providers.iter().take(place).any(|c| c.id == config.id), "duplicate_oauth_provider")?;
            match all.iter_mut().take(fixed).find(|p| p.id == config.id) {
                Some(provider) => provider.configure(config)?,
                None => {
                    if let Some(spec) =
                        crate::provider_catalog::PROVIDERS.iter().find(|p| p.oauth_id == Some(&config.id))
                    {
                        // An unregistered preset has no usable OAuth client. It stays in
                        // the picker as disabled, with its key option still available.
                        if config.client_id.is_none() {
                            continue;
                        }
                        let flow = default_preset_flow(config);
                        let has_defaults = preset_oauth_defaults(&config.id, flow).is_some();
                        let has_explicit = match flow {
                            OAuthFlow::Pkce => config.authorize_url.is_some() && config.token_url.is_some(),
                            OAuthFlow::Device => config.device_authorization_url.is_some() && config.token_url.is_some(),
                        };
                        let has_partial = config.authorize_url.is_some()
                            || config.device_authorization_url.is_some()
                            || config.token_url.is_some();
                        if !has_defaults && !has_explicit && has_partial {
                            return Err(AiError::rejected("invalid_oauth_provider"));
                        }
                        if (!has_defaults && !has_explicit)
                            || (spec.default_base_url.is_empty() && config.api_base.is_none())
                        {
                            continue;
                        }
                        all.push(OAuthProvider::configured(config, spec)?);
                    } else {
                        custom += 1;
                        ensure(custom <= MAX_CUSTOM_PROVIDERS, "too_many_oauth_providers")?;
                        all.push(OAuthProvider::custom(config)?);
                    }
                }
            }
        }
        Ok(all)
    }
}

/// How a provider gives a token out for a code.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Dialect {
    /// RFC 8628 when the user-facing site differs from the API host.
    DeviceHosts(Vec<String>),
    /// As the standards say: a form, and `access_token` in the answer.
    Standard,
    /// OpenRouter's: JSON, and a lasting key in the answer. There is no client id, and the state
    /// travels in the callback URL.
    OpenRouter,
}

/// One provider, checked. Comes from [`OAuthProvidersConfig::catalog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProvider {
    id: String,
    label: String,
    flow: OAuthFlow,
    dialect: Dialect,
    client_id: Option<String>,
    /// [`OAuthProviderConfig::authorize_url`] or `device_authorization_url`.
    start_url: String,
    token_url: String,
    api_base: Option<String>,
    redirect_uri: Option<String>,
    resource: Option<String>,
    scopes: Vec<String>,
    ca_file: Option<PathBuf>,
    endpoints: OAuthUrlUse,
}

fn built_in() -> Vec<OAuthProvider> {
    vec![
        OAuthProvider {
            id: OPENROUTER_PKCE.into(),
            label: "OpenRouter".into(),
            flow: OAuthFlow::Pkce,
            dialect: Dialect::OpenRouter,
            client_id: None,
            start_url: "https://openrouter.ai/auth".into(),
            token_url: "https://openrouter.ai/api/v1/auth/keys".into(),
            api_base: Some("https://openrouter.ai/api/v1".into()),
            redirect_uri: None,
            resource: None,
            scopes: Vec::new(),
            ca_file: None,
            endpoints: OAuthUrlUse::Endpoint,
        },
        OAuthProvider {
            id: GITHUB_DEVICE.into(),
            label: "GitHub".into(),
            flow: OAuthFlow::Device,
            dialect: Dialect::Standard,
            client_id: None,
            start_url: "https://github.com/login/device/code".into(),
            token_url: "https://github.com/login/oauth/access_token".into(),
            api_base: Some("https://models.github.ai/inference".into()),
            redirect_uri: None,
            resource: None,
            scopes: Vec::new(),
            ca_file: None,
            endpoints: OAuthUrlUse::Endpoint,
        },
    ]
}

impl OAuthProvider {
    /// Its id, which is also its file's name.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Its plain name.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// How it signs the owner in.
    pub fn flow(&self) -> OAuthFlow {
        self.flow
    }

    /// Whether the owner can sign in now: `false` until the client id it needs is set.
    pub fn is_ready(&self) -> bool {
        self.dialect == Dialect::OpenRouter || self.client_id.is_some()
    }

    /// Where its models are asked, if that is known.
    pub fn api_base(&self) -> Option<&str> {
        self.api_base.as_deref()
    }

    /// Optional registered callback URL for PKCE sign-in.
    pub fn redirect_uri(&self) -> Option<&str> {
        self.redirect_uri.as_deref()
    }

    /// Optional RFC 8707 resource indicator.
    pub fn resource(&self) -> Option<&str> {
        self.resource.as_deref()
    }

    /// Configured scopes.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// The authorization or device-authorization endpoint.
    pub fn start_url(&self) -> &str {
        &self.start_url
    }

    /// The token endpoint.
    pub fn token_url(&self) -> &str {
        &self.token_url
    }

    /// Public client id, when configured. Never a secret.
    pub fn client_id_opt(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// The operator's settings for a built-in provider.
    fn configure(&mut self, config: &OAuthProviderConfig) -> AiResult<()> {
        ensure(
            config.label.is_none()
                && config.flow.is_none()
                && config.authorize_url.is_none()
                && config.device_authorization_url.is_none()
                && config.token_url.is_none()
                && config.api_base.as_deref().is_none_or(|s| self.api_base.as_deref() == Some(s)),
            "oauth_built_in_provider_is_fixed",
        )?;
        // OpenRouter knows no client and no scope, and its keys work at its own address only.
        let plain = config.client_id.is_none()
            && config.scopes.is_empty()
            && config.api_base.is_none()
            && config.resource.is_none();
        ensure(plain || self.dialect == Dialect::Standard, "oauth_built_in_provider_is_fixed")?;
        self.set_rest(config)
    }

    /// Extra account slots enter the existing OAuth catalog only when configured.
    /// Missing slots still appear as disabled in provider_catalog::sign_in_choices.
    fn configured(config: &OAuthProviderConfig, spec: &crate::provider_catalog::ProviderSpec) -> AiResult<Self> {
        use crate::provider_catalog::AuthMethod;
        let mut entry = config.clone();
        let flow = default_preset_flow(&entry);
        let flow_ok = match flow {
            OAuthFlow::Pkce => spec.auth_methods.contains(&AuthMethod::Pkce),
            OAuthFlow::Device => spec.auth_methods.contains(&AuthMethod::DeviceCode),
        };
        ensure(flow_ok, "oauth_wrong_flow")?;
        entry.flow = Some(flow);
        entry.label = Some(spec.display_name.to_owned());
        if !spec.default_base_url.is_empty() {
            ensure(
                entry.api_base.as_deref().is_none_or(|s| s == spec.default_base_url),
                "oauth_built_in_provider_is_fixed",
            )?;
            entry.api_base = Some(spec.default_base_url.to_owned());
        }
        if let Some(defaults) = preset_oauth_defaults(&entry.id, flow) {
            if defaults.fixed_endpoints {
                ensure(
                    entry.authorize_url.is_none()
                        && entry.device_authorization_url.is_none()
                        && entry.token_url.is_none(),
                    "oauth_built_in_provider_is_fixed",
                )?;
            }
            match flow {
                OAuthFlow::Pkce => {
                    ensure(entry.device_authorization_url.is_none(), "invalid_oauth_provider")?;
                    ensure(entry.authorize_url.is_some() == entry.token_url.is_some(), "invalid_oauth_provider")?;
                    if entry.authorize_url.is_none() {
                        entry.authorize_url = Some(defaults.start_url.to_owned());
                        entry.token_url = Some(defaults.token_url.to_owned());
                    }
                }
                OAuthFlow::Device => {
                    ensure(entry.authorize_url.is_none(), "invalid_oauth_provider")?;
                    ensure(
                        entry.device_authorization_url.is_some() == entry.token_url.is_some(),
                        "invalid_oauth_provider",
                    )?;
                    if entry.device_authorization_url.is_none() {
                        entry.device_authorization_url = Some(defaults.start_url.to_owned());
                        entry.token_url = Some(defaults.token_url.to_owned());
                    }
                }
            }
            if entry.resource.is_none()
                && let Some(res) = defaults.resource
            {
                entry.resource = Some(res.to_owned());
            }
            if entry.scopes.is_empty() && !defaults.default_scopes.is_empty() {
                entry.scopes = defaults.default_scopes.iter().map(|s| (*s).to_owned()).collect();
            }
            if flow == OAuthFlow::Device && entry.allowed_verification_hosts.is_empty() {
                entry.allowed_verification_hosts =
                    defaults.verification_hosts.iter().map(|h| (*h).to_owned()).collect();
            }
        }
        Self::custom(&entry)
    }

    fn custom(config: &OAuthProviderConfig) -> AiResult<Self> {
        const BAD: &str = "invalid_oauth_provider";
        ensure(provider_id_ok(&config.id), "invalid_oauth_provider_id")?;
        let label = config.label.clone().unwrap_or_else(|| config.id.clone());
        ensure(paragraph_ok(&label, 64), BAD)?;
        let flow = config.flow.ok_or(AiError::rejected(BAD))?;
        // Exactly the one address the flow begins at.
        let start_url = match (flow, &config.authorize_url, &config.device_authorization_url) {
            (OAuthFlow::Pkce, Some(url), None) | (OAuthFlow::Device, None, Some(url)) => url.clone(),
            _ => return reject(BAD),
        };
        let token_url = config.token_url.clone().ok_or(AiError::rejected(BAD))?;
        ensure(config.client_id.is_some(), "oauth_client_id_missing")?;
        let mut provider = OAuthProvider {
            id: config.id.clone(),
            label,
            flow,
            dialect: Dialect::Standard,
            client_id: None,
            start_url,
            token_url,
            api_base: None,
            redirect_uri: None,
            resource: None,
            scopes: Vec::new(),
            ca_file: None,
            endpoints: OAuthUrlUse::Endpoint,
        };
        provider.set_rest(config)?;
        provider.check_urls()?;
        Ok(provider)
    }

    fn set_rest(&mut self, config: &OAuthProviderConfig) -> AiResult<()> {
        if !config.allowed_verification_hosts.is_empty() {
            const BAD: &str = "invalid_verification_host";
            ensure(self.flow == OAuthFlow::Device && config.allowed_verification_hosts.len() <= 8, BAD)?;
            let mut hosts = Vec::new();
            for host in &config.allowed_verification_hosts {
                ensure(
                    host.len() <= 253
                        && host.split('.').all(|label| {
                            (1..=63).contains(&label.len())
                                && !label.starts_with('-')
                                && !label.ends_with('-')
                                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        }),
                    BAD,
                )?;
                let url = validate_oauth_url(&format!("https://{host}"), OAuthUrlUse::Endpoint)?;
                ensure(url.host_str() == Some(host.to_ascii_lowercase().as_str()), BAD)?;
                hosts.push(host.to_ascii_lowercase());
            }
            self.dialect = Dialect::DeviceHosts(hosts);
        }
        if let Some(id) = &config.client_id {
            ensure(printable(id, 256), "invalid_oauth_client_id")?;
            self.client_id = Some(id.clone());
        }
        // RFC 6749, 3.3: no quote and no backslash.
        let scope_ok = |s: &String| printable(s, 128) && !s.contains(['"', '\\']);
        ensure(config.scopes.len() <= 16 && config.scopes.iter().all(scope_ok), "invalid_oauth_scope")?;
        self.scopes.clone_from(&config.scopes);
        if let Some(base) = &config.api_base {
            let url = validate_oauth_url(base, self.endpoints)?;
            ensure(url.query().is_none(), "invalid_oauth_url")?;
            self.api_base = Some(base.trim_end_matches('/').to_owned());
        }
        if let Some(redirect) = &config.redirect_uri {
            ensure(self.flow == OAuthFlow::Pkce, "invalid_oauth_url")?;
            let url = validate_oauth_url(redirect, OAuthUrlUse::RedirectUri)?;
            ensure(url.query().is_none(), "invalid_oauth_url")?;
            self.redirect_uri = Some(redirect.clone());
        }
        if let Some(res) = &config.resource {
            let url = validate_oauth_url(res, self.endpoints)?;
            ensure(url.query().is_none(), "invalid_oauth_url")?;
            self.resource = Some(res.trim_end_matches('/').to_owned());
        }
        if let Some(path) = &config.ca_file {
            ensure(path.is_absolute(), "invalid_ca_file")?;
            self.ca_file = Some(path.clone());
        }
        Ok(())
    }

    fn check_verification_uri(&self, text: &str) -> AiResult<()> {
        let url = validate_oauth_url(text, OAuthUrlUse::Endpoint)?;
        let host = url.host_str().ok_or(AiError::rejected("invalid_oauth_url"))?;
        let origin = validate_oauth_url(&self.start_url, self.endpoints)?;
        // A listed host is pinned to the default port; `url` keeps no explicit `:443`.
        let pinned = url.port().is_none()
            && match &self.dialect {
                Dialect::DeviceHosts(hosts) => hosts.iter().any(|h| h == host),
                // The loopback test issuer has a separate, fixed browser site.
                #[cfg(test)]
                _ if self.endpoints == OAuthUrlUse::TestServer => host == "id.example.org",
                _ => false,
            };
        let same_origin =
            origin.host_str() == Some(host) && origin.port_or_known_default() == url.port_or_known_default();
        ensure(pinned || same_origin, "oauth_verification_host_mismatch")
    }

    /// Only an authorization URL may have a query, and in it nothing a sign-in adds.
    fn check_urls(&self) -> AiResult<()> {
        const BAD: &str = "invalid_oauth_url";
        let start = validate_oauth_url(&self.start_url, self.endpoints)?;
        match self.flow {
            OAuthFlow::Device => ensure(start.query().is_none(), BAD)?,
            OAuthFlow::Pkce => {
                let reserved = |name: &str| RESERVED_PARAMETERS.iter().any(|r| r.eq_ignore_ascii_case(name));
                ensure(!start.query_pairs().any(|(name, _)| reserved(&name)), BAD)?;
            }
        }
        ensure(validate_oauth_url(&self.token_url, self.endpoints)?.query().is_none(), BAD)
    }

    fn client_id(&self) -> AiResult<&str> {
        self.client_id.as_deref().ok_or(AiError::rejected("oauth_client_id_missing"))
    }

    /// What its URLs are held to ([`validate_oauth_url`]).
    pub(crate) fn url_use(&self) -> OAuthUrlUse {
        self.endpoints
    }

    /// Certificates to trust besides the caller's.
    pub(crate) fn ca_file(&self) -> Option<&Path> {
        self.ca_file.as_deref()
    }

    /// A provider whose addresses are a test's own server on this machine.
    #[cfg(test)]
    pub(crate) fn for_test(id: &str, base: &str, api_base: Option<&str>) -> Self {
        OAuthProvider {
            id: id.into(),
            label: "Example".into(),
            flow: OAuthFlow::Device,
            dialect: Dialect::Standard,
            client_id: Some("client-1".into()),
            start_url: format!("{base}/start"),
            token_url: format!("{base}/token"),
            api_base: api_base.map(str::to_owned),
            redirect_uri: None,
            resource: None,
            scopes: Vec::new(),
            ca_file: None,
            endpoints: OAuthUrlUse::TestServer,
        }
    }

    /// What asking this provider's models takes.
    pub fn bind(&self, tokens: &OAuthTokens) -> AiResult<OAuthModelBinding> {
        ensure(tokens.provider_id == self.id, "oauth_wrong_provider")?;
        Ok(OAuthModelBinding {
            provider_id: self.id.clone(),
            api_base: self.api_base.clone().ok_or(AiError::rejected("oauth_api_base_missing"))?,
            access_token: tokens.access_token.clone(),
            expires_at: tokens.expires_at,
        })
    }
}

/// `[a-z0-9_-]{1,48}`: it names a file.
fn provider_id_ok(id: &str) -> bool {
    (1..=48).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Visible ASCII without a space, from 1 to `max` bytes.
fn printable(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

// ---------------------------------------------------------------------------------------------
// Tokens.
// ---------------------------------------------------------------------------------------------

/// What a provider gave out.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthTokens {
    provider_id: String,
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    /// `None` for a token that does not end.
    expires_at: Option<i64>,
    obtained_at: i64,
}

impl OAuthTokens {
    /// Made-up tokens for a test.
    #[cfg(test)]
    pub(crate) fn for_test(provider_id: &str, access: &str, refresh: Option<&str>, expires_at: Option<i64>, obtained_at: i64) -> Self {
        OAuthTokens {
            provider_id: provider_id.into(),
            access_token: Zeroizing::new(access.into()),
            refresh_token: refresh.map(|r| Zeroizing::new(r.to_owned())),
            expires_at,
            obtained_at,
        }
    }

    /// Whose.
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// When it ends; `None` if it does not.
    pub fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    /// When it was given out.
    pub fn obtained_at(&self) -> i64 {
        self.obtained_at
    }

    /// Whether it can be renewed without the owner.
    pub fn can_refresh(&self) -> bool {
        self.refresh_token.is_some()
    }
}

impl fmt::Debug for OAuthTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokens")
            .field("provider_id", &self.provider_id)
            .field("expires_at", &self.expires_at)
            .field("can_refresh", &self.can_refresh())
            .finish_non_exhaustive()
    }
}

/// What asking a signed-in provider's model takes. For advice only.
#[derive(Clone)]
pub struct OAuthModelBinding {
    provider_id: String,
    api_base: String,
    access_token: Zeroizing<String>,
    expires_at: Option<i64>,
}

impl OAuthModelBinding {
    /// Whose.
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// Where its models are asked.
    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    /// When it stops working; `None` if it does not.
    pub fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    /// The `Authorization` header.
    pub fn authorization(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.access_token.as_str()))
    }

    /// Always `none`: signing in never lets a model act.
    pub const fn execution_authority(&self) -> &'static str {
        EXECUTION_AUTHORITY
    }
}

impl fmt::Debug for OAuthModelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthModelBinding")
            .field("provider_id", &self.provider_id)
            .field("api_base", &self.api_base)
            .field("expires_at", &self.expires_at)
            .field("execution_authority", &self.execution_authority())
            .finish_non_exhaustive()
    }
}

/// `Zeroizing<String>` in a file or an answer.
mod secret {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(s: &Zeroizing<String>, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }

    /// The same, where it may be missing.
    pub(super) mod maybe {
        use super::{Deserialize, Deserializer, Serializer, Zeroizing};

        pub(in super::super) fn serialize<S: Serializer>(
            s: &Option<Zeroizing<String>>,
            to: S,
        ) -> Result<S::Ok, S::Error> {
            match s {
                Some(s) => to.serialize_some(s.as_str()),
                None => to.serialize_none(),
            }
        }

        pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Zeroizing<String>>, D::Error> {
            Ok(Option::<String>::deserialize(d)?.map(Zeroizing::new))
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFile {
    schema: String,
    provider_id: String,
    #[serde(with = "secret")]
    access_token: Zeroizing<String>,
    #[serde(with = "secret::maybe", default)]
    refresh_token: Option<Zeroizing<String>>,
    expires_at: Option<i64>,
    obtained_at: i64,
}

/// The tokens of every provider, in the manager's own directory of model keys. One store for one
/// directory: what keeps a renewal and a disconnect apart is inside it.
#[derive(Debug)]
pub struct OAuthTokenStore {
    dir: PathBuf,
    /// Held while a file is changed, and never while a provider is asked.
    disk: std::sync::Mutex<BTreeMap<String, Weak<()>>>,
    /// Held while a token is renewed: a refresh token often works only once.
    refreshing: tokio::sync::Mutex<()>,
}

impl OAuthTokenStore {
    /// Use this directory, and make it if it is not there. It has to be the manager's own, with
    /// mode `0700`.
    pub fn open(model_keys_dir: &Path) -> AiResult<Self> {
        ensure(model_keys_dir.is_absolute(), "invalid_model_keys_dir")?;
        store_fs::ensure_private_dir(model_keys_dir)?;
        Ok(OAuthTokenStore {
            dir: model_keys_dir.to_owned(),
            disk: std::sync::Mutex::new(BTreeMap::new()),
            refreshing: tokio::sync::Mutex::new(()),
        })
    }

    /// The only one that changes a file. Refused for good once a change broke off half way.
    fn change(&self) -> AiResult<std::sync::MutexGuard<'_, BTreeMap<String, Weak<()>>>> {
        self.disk.lock().map_err(|_| AiError::rejected("oauth_token_store_failed"))
    }

    fn path(&self, provider_id: &str) -> AiResult<PathBuf> {
        ensure(provider_id_ok(provider_id), "invalid_oauth_provider_id")?;
        Ok(self.dir.join(format!("{provider_id}.oauth.json")))
    }

    /// Start or replace a pending sign-in. Keep the current credentials until the
    /// replacement has succeeded. Clones allow cancellation while an exchange is in flight.
    pub fn begin_sign_in(&self, provider: &OAuthProvider) -> AiResult<SignInAttempt> {
        ensure(provider.is_ready(), "oauth_client_id_missing")?;
        let mut active = self.change()?;
        active.retain(|_, marker| marker.strong_count() != 0);
        ensure(
            active.contains_key(provider.id()) || active.len() < MAX_CUSTOM_PROVIDERS + 8,
            "oauth_too_many_sign_ins",
        )?;
        let marker = Arc::new(());
        active.insert(provider.id.clone(), Arc::downgrade(&marker));
        Ok(SignInAttempt { provider_id: provider.id.clone(), marker })
    }

    /// Cancel only the matching attempt. A late cancel leaves a newer attempt alone.
    pub fn cancel(&self, attempt: &SignInAttempt) -> AiResult<bool> {
        let mut active = self.change()?;
        if !attempt.current(&active) {
            return Ok(false);
        }
        active.remove(&attempt.provider_id);
        Ok(true)
    }

    /// Single-use commit, under the same lock as cancel, reconnect and disconnect.
    pub fn complete_sign_in(&self, attempt: SignInAttempt, tokens: &OAuthTokens) -> AiResult<()> {
        ensure(attempt.provider_id == tokens.provider_id, "oauth_wrong_provider")?;
        let mut active = self.change()?;
        ensure(attempt.current(&active), "oauth_sign_in_over")?;
        active.remove(&attempt.provider_id);
        self.write(tokens)
    }

    /// Keep these tokens in place of the provider's earlier ones.
    pub fn save(&self, tokens: &OAuthTokens) -> AiResult<()> {
        let mut active = self.change()?;
        active.remove(&tokens.provider_id);
        self.write(tokens)
    }

    /// Keep `replacement`, if what is kept is still `expected`. Otherwise the owner has
    /// disconnected or signed in anew, and that stands: `oauth_sign_in_changed`.
    pub fn save_if_unchanged(&self, expected: &OAuthTokens, replacement: &OAuthTokens) -> AiResult<()> {
        ensure(expected.provider_id == replacement.provider_id, "oauth_wrong_provider")?;
        let _one = self.change()?;
        ensure(self.load(&expected.provider_id)?.as_ref() == Some(expected), "oauth_sign_in_changed")?;
        self.write(replacement)
    }

    /// Under [`OAuthTokenStore::change`].
    fn write(&self, tokens: &OAuthTokens) -> AiResult<()> {
        let path = self.path(&tokens.provider_id)?;
        let file = TokenFile {
            schema: TOKEN_SCHEMA.into(),
            provider_id: tokens.provider_id.clone(),
            access_token: tokens.access_token.clone(),
            refresh_token: tokens.refresh_token.clone(),
            expires_at: tokens.expires_at,
            obtained_at: tokens.obtained_at,
        };
        // All the room at once, so that growing leaves no copy of a token behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_OAUTH_RESPONSE));
        serde_json::to_writer(&mut *bytes, &file).map_err(|_| AiError::rejected("serialization_failed"))?;
        store_fs::write_private_file_atomic(&path, &bytes)?;
        Ok(())
    }

    /// The provider's tokens; `None` where the owner is not signed in.
    pub fn load(&self, provider_id: &str) -> AiResult<Option<OAuthTokens>> {
        const BAD: &str = "invalid_oauth_token_file";
        let path = self.path(provider_id)?;
        store_fs::check_private_dir(&self.dir)?;
        let rule = store_fs::ModeRule::ExactlyOwnerRw;
        let bytes = match store_fs::read_private_file_bounded(&path, MAX_OAUTH_RESPONSE as u64, rule) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(spud_store::StoreError::Missing) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let file: TokenFile = serde_json::from_slice(&bytes).map_err(|_| AiError::rejected(BAD))?;
        let token_ok = |t: &Zeroizing<String>| printable(t, MAX_TOKEN);
        ensure(
            file.schema == TOKEN_SCHEMA
                && file.provider_id == provider_id
                && token_ok(&file.access_token)
                && file.refresh_token.as_ref().is_none_or(token_ok),
            BAD,
        )?;
        Ok(Some(OAuthTokens {
            provider_id: file.provider_id,
            access_token: file.access_token,
            refresh_token: file.refresh_token,
            expires_at: file.expires_at,
            obtained_at: file.obtained_at,
        }))
    }

    /// Forget the provider's tokens: the file is overwritten with zeros, then removed. `false`
    /// where there was none. The provider is not told; the owner can withdraw the access there.
    pub fn disconnect(&self, provider_id: &str) -> AiResult<bool> {
        use std::io::Write;
        let path = self.path(provider_id)?;
        let mut active = self.change()?;
        active.remove(provider_id);
        store_fs::check_private_dir(&self.dir)?;
        let before = match store_fs::check_private_file(&path, store_fs::ModeRule::ExactlyOwnerRw) {
            Ok(meta) => meta,
            Err(spud_store::StoreError::Missing) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let mut file = open_to_wipe(&path, &before)?;
        let zeros = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX).min(MAX_OAUTH_RESPONSE);
        file.write_all(&vec![0; zeros])?;
        file.sync_all()?;
        drop(file);
        std::fs::remove_file(&path)?;
        store_fs::sync_dir(&self.dir)?;
        Ok(true)
    }
}

/// Manager-local capability for a pending replacement. Never sent to a browser.
#[derive(Debug, Clone)]
pub struct SignInAttempt {
    provider_id: String,
    marker: Arc<()>,
}

impl SignInAttempt {
    fn current(&self, active: &BTreeMap<String, Weak<()>>) -> bool {
        active.get(&self.provider_id).is_some_and(|p| p.ptr_eq(&Arc::downgrade(&self.marker)))
    }
}

/// Open a token file to write over it: no link, nothing that could hold the manager up, and the
/// very file that was looked at.
fn open_to_wipe(path: &Path, before: &std::fs::Metadata) -> AiResult<std::fs::File> {
    let flags = OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let opened = nix::fcntl::open(path, flags, nix::sys::stat::Mode::empty()).map_err(std::io::Error::from)?;
    let file = std::fs::File::from(opened);
    let meta = file.metadata()?;
    ensure(store_fs::inode_of(&meta) == store_fs::inode_of(before), "oauth_token_file_changed")?;
    store_fs::check_private_meta(&meta, store_fs::ModeRule::ExactlyOwnerRw)?;
    Ok(file)
}

// ---------------------------------------------------------------------------------------------
// PKCE.
// ---------------------------------------------------------------------------------------------

fn random_text<const N: usize>() -> AiResult<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    getrandom::getrandom(bytes.as_mut_slice()).map_err(|_| AiError::rejected("oauth_no_randomness"))?;
    Ok(Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

/// RFC 7636, 4.2: `S256`, the only method used.
fn challenge_of(verifier: &str) -> String {
    BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// How the owner returns the authorization response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PkceMode {
    #[default]
    Redirect,
    PasteCode,
}

/// A request hint. Default omits the parameter entirely.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    #[default]
    Default,
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    pub fn clamp_to(self, supported: &[Self]) -> Self {
        supported.iter().copied().filter(|level| *level <= self).max().unwrap_or_default()
    }
}

/// One sign-in through the browser, from [`PkceSession::start`] to
/// [`OAuthClient::finish_pkce`], which uses it up.
pub struct PkceSession {
    mode: PkceMode,
    provider_id: String,
    redirect_uri: String,
    verifier: Zeroizing<String>,
    state: Zeroizing<String>,
    authorize_url: String,
    expires_at: i64,
}

impl PkceSession {
    /// Begin. `redirect_uri` is where the manager's own console hears the answer.
    pub fn start(provider: &OAuthProvider, redirect_uri: &str, now: i64) -> AiResult<Self> {
        Self::start_with_mode(provider, redirect_uri, PkceMode::Redirect, now)
    }

    /// In paste mode use a registered callback without a query. On a remote device
    /// the callback need not load. Copy the returned URL, including its state.
    pub fn start_with_mode(provider: &OAuthProvider, redirect_uri: &str, mode: PkceMode, now: i64) -> AiResult<Self> {
        ensure(provider.flow == OAuthFlow::Pkce, "oauth_wrong_flow")?;
        let mut callback = validate_oauth_url(redirect_uri, OAuthUrlUse::RedirectUri)?;
        ensure(mode == PkceMode::Redirect || callback.query().is_none(), "invalid_oauth_url")?;
        let taken = callback.query_pairs().any(|(name, _)| matches!(&*name, "state" | "code" | "error"));
        ensure(!taken, "invalid_oauth_url")?;
        let mut url = validate_oauth_url(&provider.start_url, provider.endpoints)?;

        let verifier = random_text::<32>()?;
        let state = random_text::<24>()?;
        let challenge = challenge_of(&verifier);
        match provider.dialect {
            Dialect::OpenRouter => {
                callback.query_pairs_mut().append_pair("state", &state);
                url.query_pairs_mut().append_pair("callback_url", callback.as_str());
            }
            Dialect::Standard | Dialect::DeviceHosts(_) => {
                url.query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("client_id", provider.client_id()?)
                    .append_pair("redirect_uri", redirect_uri)
                    .append_pair("state", &state);
                if !provider.scopes.is_empty() {
                    url.query_pairs_mut().append_pair("scope", &provider.scopes.join(" "));
                }
                if let Some(resource) = &provider.resource {
                    url.query_pairs_mut().append_pair("resource", resource);
                }
            }
        }
        url.query_pairs_mut().append_pair("code_challenge", &challenge).append_pair("code_challenge_method", "S256");
        Ok(PkceSession {
            mode,
            provider_id: provider.id.clone(),
            redirect_uri: redirect_uri.to_owned(),
            verifier,
            state,
            authorize_url: url.into(),
            expires_at: now.saturating_add(PKCE_TTL_SECS),
        })
    }

    pub fn mode(&self) -> PkceMode {
        self.mode
    }

    /// Consume the single-use verifier without exchanging a code.
    pub fn cancel(self) {}

    /// Where to send the owner's browser.
    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    /// Whose.
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// When it is too late to come back.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Whether `returned` is this session's state. In constant time.
    pub fn state_matches(&self, returned: &str) -> bool {
        self.state.as_bytes().ct_eq(returned.as_bytes()).into()
    }
}

impl fmt::Debug for PkceSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceSession")
            .field("provider_id", &self.provider_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// The device code.
// ---------------------------------------------------------------------------------------------

/// One sign-in by device code: what to show the owner, and how far it has come.
pub struct DeviceAuthStart {
    provider_id: String,
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_at: i64,
    interval_secs: i64,
    next_poll_at: i64,
    polls: u32,
    over: bool,
}

impl DeviceAuthStart {
    /// Stop polling and drop the device secret immediately.
    pub fn cancel(&mut self) {
        self.over = true;
        self.device_code = Zeroizing::new(String::new());
    }

    /// The short code for the owner to type.
    pub fn user_code(&self) -> &str {
        &self.user_code
    }

    /// Where to type it.
    pub fn verification_uri(&self) -> &str {
        &self.verification_uri
    }

    /// The same with the code in it, for a QR code.
    pub fn verification_uri_complete(&self) -> Option<&str> {
        self.verification_uri_complete.as_deref()
    }

    /// Whose.
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    /// When the code stops working.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// How long to leave between two polls, now.
    pub fn interval_secs(&self) -> i64 {
        self.interval_secs
    }

    /// Leave `secs` from now on.
    fn wait(&mut self, secs: i64, now: i64) -> i64 {
        self.interval_secs = secs.min(MAX_DEVICE_INTERVAL);
        self.next_poll_at = now.saturating_add(self.interval_secs);
        self.interval_secs
    }
}

impl fmt::Debug for DeviceAuthStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthStart")
            .field("provider_id", &self.provider_id)
            .field("expires_at", &self.expires_at)
            .field("interval_secs", &self.interval_secs)
            .field("polls", &self.polls)
            .finish_non_exhaustive()
    }
}

/// What a poll found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevicePoll {
    /// The owner has not answered. Poll again in so many seconds.
    Pending {
        /// How many.
        retry_in: i64,
    },
    /// The owner agreed. The tokens are not yet saved.
    Granted(OAuthTokens),
    /// The owner, or the provider, said no.
    Denied,
    /// It took too long.
    Expired,
}

/// What [`OAuthClient::refresh_token_if_needed`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// The owner is not signed in.
    NotSignedIn,
    /// The token still holds.
    Valid(OAuthTokens),
    /// A new token was given out, and saved.
    Refreshed(OAuthTokens),
    /// It ended, and only the owner can renew it.
    SignInAgain,
}

// ---------------------------------------------------------------------------------------------
// The client.
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct DeviceReply {
    #[serde(with = "secret")]
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u32,
    interval: Option<u32>,
}

/// A token, or why there is none. What a provider adds besides is not read.
#[derive(Deserialize)]
struct TokenReply {
    #[serde(with = "secret::maybe", default)]
    access_token: Option<Zeroizing<String>>,
    /// OpenRouter's.
    #[serde(with = "secret::maybe", default)]
    key: Option<Zeroizing<String>>,
    #[serde(with = "secret::maybe", default)]
    refresh_token: Option<Zeroizing<String>>,
    token_type: Option<String>,
    expires_in: Option<u32>,
    error: Option<String>,
    interval: Option<u32>,
}

/// Why a provider gave no token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoToken {
    Pending,
    /// With the interval it asks for, if it names one.
    SlowDown(Option<u32>),
    Expired,
    Denied,
    InvalidGrant,
    Other,
}

/// Talks to one provider.
pub struct OAuthClient {
    provider: OAuthProvider,
    http: reqwest::Client,
}

impl fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClient").field("provider", &self.provider).finish_non_exhaustive()
    }
}

impl OAuthClient {
    /// A client that checks the provider's certificate against `roots` and the provider's
    /// `ca_file`. Refused where that leaves nothing to check against.
    pub fn new(provider: OAuthProvider, roots: rustls::RootCertStore) -> AiResult<Self> {
        provider.check_urls()?;
        let roots = outbound::trust_roots(roots, provider.ca_file.as_deref())?;
        ensure(!roots.is_empty(), "oauth_needs_certificate_check")?;
        let http = outbound::client(roots, Reach::Public, REQUEST_TIMEOUT)?;
        Ok(OAuthClient { provider, http })
    }

    /// The provider.
    pub fn provider(&self) -> &OAuthProvider {
        &self.provider
    }

    /// Change the code the browser brought back for tokens. `returned_state` and `code` are the
    /// callback's. The session is used up, whatever comes of it.
    pub async fn finish_pkce(
        &self,
        session: PkceSession,
        returned_state: &str,
        code: &str,
        now: i64,
    ) -> AiResult<OAuthTokens> {
        ensure(session.mode == PkceMode::Redirect, "oauth_wrong_mode")?;
        self.exchange_pkce(session, returned_state, code, now).await
    }

    /// Accept the copied callback, never a state-less code. The callback, in the
    /// same canonical form as the one sent at the start, is compared before
    /// decoding. Neither the callback nor its query is requested.
    pub async fn finish_pkce_paste(&self, session: PkceSession, pasted: &str, now: i64) -> AiResult<OAuthTokens> {
        const BAD: &str = "invalid_oauth_callback";
        ensure(session.mode == PkceMode::PasteCode, "oauth_wrong_mode")?;
        ensure(pasted.len() <= MAX_CODE * 3 + 1024 && pasted.bytes().all(|b| b.is_ascii_graphic()), BAD)?;
        let (target, query) = pasted.split_once('?').ok_or(AiError::rejected(BAD))?;
        ensure(!query.contains('#'), BAD)?;
        let canonical =
            |text: &str| validate_oauth_url(text, OAuthUrlUse::RedirectUri).map_err(|_| AiError::rejected(BAD));
        let mut parser = canonical(target)?;
        // `session.redirect_uri` itself stays verbatim for the token request (RFC 6749, 4.1.3).
        let expected = canonical(&session.redirect_uri)?;
        ensure(parser.query().is_none() && expected.query().is_none() && parser.as_str() == expected.as_str(), BAD)?;
        parser.set_query(Some(query));
        let (mut code, mut state) = (None, None);
        for (key, value) in parser.query_pairs() {
            match key.as_ref() {
                "code" if code.is_none() => code = Some(Zeroizing::new(value.into_owned())),
                "state" if state.is_none() => state = Some(Zeroizing::new(value.into_owned())),
                // Standard OIDC / OAuth 2.0 callback metadata returned alongside `code` and
                // `state` (RFC 9207 `iss`, OpenAI `client_id`, Google `scope`/`authuser`/`prompt`/`hd`,
                // OIDC `session_state`). Never overrides `code`, `state`, or an `error` refusal.
                "iss" | "scope" | "client_id" | "session_state" | "authuser" | "prompt" | "hd"
                    if value.len() <= 512 && value.bytes().all(|b| b.is_ascii_graphic() || b == b' ') => {}
                _ => return reject(BAD),
            }
        }
        let state = state.ok_or(AiError::rejected(BAD))?;
        let code = code.ok_or(AiError::rejected(BAD))?;
        self.finish_pkce_paste_code(session, &state, &code, now).await
    }

    /// For providers returning two separate fields, accept the code with the
    /// returned state. Never substitute a state from the pending session.
    pub async fn finish_pkce_paste_code(
        &self,
        session: PkceSession,
        returned_state: &str,
        code: &str,
        now: i64,
    ) -> AiResult<OAuthTokens> {
        ensure(session.mode == PkceMode::PasteCode, "oauth_wrong_mode")?;
        self.exchange_pkce(session, returned_state, code, now).await
    }

    async fn exchange_pkce(
        &self,
        session: PkceSession,
        returned_state: &str,
        code: &str,
        now: i64,
    ) -> AiResult<OAuthTokens> {
        ensure(session.provider_id == self.provider.id, "oauth_wrong_provider")?;
        ensure(session.state_matches(returned_state), "oauth_state_mismatch")?;
        ensure(now < session.expires_at, "oauth_session_expired")?;
        ensure(printable(code, MAX_CODE), "invalid_oauth_code")?;
        let verifier = session.verifier.as_str();
        let body = match self.provider.dialect {
            Dialect::OpenRouter => Body::Json(openrouter_body(code, verifier)),
            Dialect::Standard | Dialect::DeviceHosts(_) => {
                let mut members = vec![
                    ("grant_type", "authorization_code"),
                    ("client_id", self.provider.client_id()?),
                    ("code", code),
                    ("code_verifier", verifier),
                    ("redirect_uri", &session.redirect_uri),
                ];
                if let Some(resource) = self.provider.resource.as_deref() {
                    members.push(("resource", resource));
                }
                Body::Form(form(&members))
            }
        };
        self.token(body, now).await?.map_err(|_| AiError::rejected("oauth_refused"))
    }

    /// Ask for a device code, and for the short code to show the owner.
    pub async fn start_device(&self, now: i64) -> AiResult<DeviceAuthStart> {
        const BAD: &str = "invalid_oauth_reply";
        ensure(self.provider.flow == OAuthFlow::Device, "oauth_wrong_flow")?;
        let scope = self.provider.scopes.join(" ");
        let mut members = vec![("client_id", self.provider.client_id()?)];
        if !scope.is_empty() {
            members.push(("scope", &scope));
        }
        if let Some(resource) = self.provider.resource.as_deref() {
            members.push(("resource", resource));
        }
        let (status, bytes) = self.post(&self.provider.start_url, Body::Form(form(&members))).await?;
        ensure(status.is_success(), "oauth_refused")?;
        let reply: DeviceReply = serde_json::from_slice(&bytes).map_err(|_| AiError::rejected(BAD))?;
        ensure(printable(&reply.device_code, MAX_CODE), BAD)?;
        // Shown to the owner, so nothing but what a code is made of.
        let typed = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        ensure((1..=32).contains(&reply.user_code.len()) && reply.user_code.bytes().all(typed), BAD)?;
        // The owner's browser goes there, so it is held to what every endpoint is.
        self.provider.check_verification_uri(&reply.verification_uri)?;
        let complete = reply.verification_uri_complete.filter(|u| self.provider.check_verification_uri(u).is_ok());
        let interval_secs = interval(reply.interval);
        Ok(DeviceAuthStart {
            provider_id: self.provider.id.clone(),
            device_code: reply.device_code,
            user_code: reply.user_code,
            verification_uri: reply.verification_uri,
            verification_uri_complete: complete,
            expires_at: now.saturating_add(i64::from(reply.expires_in).min(MAX_DEVICE_SECS)),
            interval_secs,
            next_poll_at: now.saturating_add(interval_secs),
            polls: 0,
            over: false,
        })
    }

    /// Ask once whether the owner has agreed. Too early, and it answers
    /// [`DevicePoll::Pending`] without asking. After an error that is
    /// `oauth_transport_failed` it may be tried again; after any other the sign-in is over.
    pub async fn poll_device_token(&self, start: &mut DeviceAuthStart, now: i64) -> AiResult<DevicePoll> {
        ensure(start.provider_id == self.provider.id, "oauth_wrong_provider")?;
        ensure(!start.over, "oauth_sign_in_over")?;
        if now >= start.expires_at || start.polls >= MAX_DEVICE_POLLS {
            start.over = true;
            return Ok(DevicePoll::Expired);
        }
        if now < start.next_poll_at {
            return Ok(DevicePoll::Pending { retry_in: start.next_poll_at.saturating_sub(now) });
        }
        start.polls += 1;
        start.next_poll_at = now.saturating_add(start.interval_secs);
        let body = form(&[
            ("grant_type", DEVICE_GRANT),
            ("client_id", self.provider.client_id()?),
            ("device_code", &start.device_code),
        ]);
        let current = start.interval_secs;
        let answer = match self.token(Body::Form(body), now).await {
            Ok(answer) => answer,
            Err(e) if e.is("oauth_transport_failed") => {
                // RFC 8628, 3.5: back off.
                start.wait(current.saturating_mul(2), now);
                return Err(e);
            }
            Err(e) => {
                start.over = true;
                return Err(e);
            }
        };
        let found = match answer {
            Err(NoToken::Pending) => return Ok(DevicePoll::Pending { retry_in: start.wait(current, now) }),
            Err(NoToken::SlowDown(asked)) => {
                let slower = current.saturating_add(DEVICE_INTERVAL).max(asked.map_or(0, i64::from));
                return Ok(DevicePoll::Pending { retry_in: start.wait(slower, now) });
            }
            Ok(tokens) => Ok(DevicePoll::Granted(tokens)),
            Err(NoToken::Denied) => Ok(DevicePoll::Denied),
            Err(NoToken::Expired) => Ok(DevicePoll::Expired),
            Err(NoToken::InvalidGrant | NoToken::Other) => reject("oauth_refused"),
        };
        start.over = true;
        found
    }

    /// The provider's token, renewed and saved if it ends within [`REFRESH_SKEW_SECS`].
    pub async fn refresh_token_if_needed(&self, store: &OAuthTokenStore, now: i64) -> AiResult<RefreshOutcome> {
        let id = &self.provider.id;
        // One at a time: the second finds the token the first one brought.
        let _one = store.refreshing.lock().await;
        let Some(tokens) = store.load(id)? else { return Ok(RefreshOutcome::NotSignedIn) };
        let Some(ends) = tokens.expires_at else { return Ok(RefreshOutcome::Valid(tokens)) };
        if ends.saturating_sub(now) > REFRESH_SKEW_SECS {
            return Ok(RefreshOutcome::Valid(tokens));
        }
        let Some(refresh) = &tokens.refresh_token else {
            return Ok(if now < ends { RefreshOutcome::Valid(tokens) } else { RefreshOutcome::SignInAgain });
        };
        let mut members = vec![
            ("grant_type", "refresh_token"),
            ("client_id", self.provider.client_id()?),
            ("refresh_token", refresh),
        ];
        if let Some(resource) = self.provider.resource.as_deref() {
            members.push(("resource", resource));
        }
        let body = form(&members);
        match self.token(Body::Form(body), now).await? {
            Ok(mut new) => {
                // RFC 6749, 6: without a new one, the old one still works.
                if new.refresh_token.is_none() {
                    new.refresh_token.clone_from(&tokens.refresh_token);
                }
                // The owner may have disconnected, or signed in anew, meanwhile: that stands.
                store.save_if_unchanged(&tokens, &new)?;
                Ok(RefreshOutcome::Refreshed(new))
            }
            Err(NoToken::InvalidGrant | NoToken::Expired | NoToken::Denied) => Ok(RefreshOutcome::SignInAgain),
            Err(_) => reject("oauth_refused"),
        }
    }

    async fn token(&self, body: Body, now: i64) -> AiResult<Result<OAuthTokens, NoToken>> {
        const BAD: &str = "invalid_oauth_reply";
        let (status, bytes) = self.post(&self.provider.token_url, body).await?;
        // A provider in trouble is not one that says no.
        ensure(!status.is_server_error(), "oauth_transport_failed")?;
        let Ok(reply) = serde_json::from_slice::<TokenReply>(&bytes) else {
            return if status.is_success() { reject(BAD) } else { Ok(Err(NoToken::Other)) };
        };
        // GitHub says no with status 200.
        if let Some(error) = &reply.error {
            return Ok(Err(match error.as_str() {
                "authorization_pending" => NoToken::Pending,
                "slow_down" => NoToken::SlowDown(reply.interval),
                "expired_token" => NoToken::Expired,
                "access_denied" => NoToken::Denied,
                "invalid_grant" => NoToken::InvalidGrant,
                _ => NoToken::Other,
            }));
        }
        if !status.is_success() {
            return Ok(Err(NoToken::Other));
        }
        let standard = self.provider.dialect != Dialect::OpenRouter;
        let bearer = reply.token_type.as_deref().is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
        ensure(bearer || !standard, "oauth_unknown_token_type")?;
        let access_token = if standard { reply.access_token } else { reply.key }.ok_or(AiError::rejected(BAD))?;
        let refresh_token = reply.refresh_token.filter(|_| standard);
        ensure(printable(&access_token, MAX_TOKEN), BAD)?;
        ensure(refresh_token.as_ref().is_none_or(|t| printable(t, MAX_TOKEN)), BAD)?;
        Ok(Ok(OAuthTokens {
            provider_id: self.provider.id.clone(),
            access_token,
            refresh_token,
            expires_at: reply.expires_in.map(|secs| now.saturating_add(i64::from(secs))),
            obtained_at: now,
        }))
    }

    async fn post(&self, url: &str, body: Body) -> AiResult<(reqwest::StatusCode, Zeroizing<Vec<u8>>)> {
        const FAILED: &str = "oauth_transport_failed";
        let url = validate_oauth_url(url, self.provider.endpoints)?;
        let (kind, body) = match &body {
            Body::Form(text) => ("application/x-www-form-urlencoded", text),
            Body::Json(text) => ("application/json", text),
        };
        let request = self.http.post(url).header("accept", "application/json").header("content-type", kind);
        let sent = request.body(body.as_bytes().to_vec()).send().await;
        let response = sent.map_err(|_| AiError::rejected(FAILED))?;
        let status = response.status();
        ensure(!status.is_redirection(), "oauth_redirect_refused")?;
        let bytes = outbound::bounded_body(response, MAX_OAUTH_RESPONSE, FAILED, "oauth_reply_too_large").await?;
        Ok((status, bytes))
    }
}

/// How long to leave between polls.
fn interval(asked: Option<u32>) -> i64 {
    asked.map_or(DEVICE_INTERVAL, i64::from).clamp(DEVICE_INTERVAL, MAX_DEVICE_INTERVAL)
}

enum Body {
    Form(Zeroizing<String>),
    Json(Zeroizing<String>),
}

/// What OpenRouter is sent for a code, in a buffer that is wiped and never grows. Both parts are
/// plain visible ASCII; the code may still hold a quote or a backslash.
fn openrouter_body(code: &str, verifier: &str) -> Zeroizing<String> {
    let mut body = Zeroizing::new(String::with_capacity(OPENROUTER_BODY));
    body.push_str("{\"code\":\"");
    for c in code.chars() {
        if matches!(c, '"' | '\\') {
            body.push('\\');
        }
        body.push(c);
    }
    body.push_str("\",\"code_challenge_method\":\"S256\",\"code_verifier\":\"");
    body.push_str(verifier);
    body.push_str("\"}");
    body
}

/// `application/x-www-form-urlencoded`, in a buffer that is wiped.
fn form(members: &[(&str, &str)]) -> Zeroizing<String> {
    // Three bytes for one, at most, so that it never grows.
    let room = members.iter().map(|(k, v)| (k.len() + v.len()) * 3 + 2).sum();
    let mut out = Zeroizing::new(String::with_capacity(room));
    let hex = |nibble: u8| char::from_digit(u32::from(nibble), 16).unwrap_or('0').to_ascii_uppercase();
    for (name, value) in members {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(name);
        out.push('=');
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                out.push(char::from(b));
            } else {
                out.push('%');
                out.push(hex(b >> 4));
                out.push(hex(b & 0xf));
            }
        }
    }
    out
}
