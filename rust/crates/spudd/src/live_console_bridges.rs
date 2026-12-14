//! What the console asks the manager to do for it at once, besides changing a setting: sign in to
//! a model provider, test line 3's external agent, send a test notification, export a case
//! sanitized, check the backups, and fill in a sensor sheet. Each function is one request, ready
//! for the console's own interfaces to call ([`crate::live_console`] glues them in).
//!
//! **Off unless switched on**, each by its own switch in `[console_changes]`:
//!
//! | Function | Switch |
//! |---|---|
//! | [`OAuthBridge::open`] and the `oauth_*` functions | `allow_external_models` (a provider's model is outside this network), with `model_keys_dir` |
//! | [`probe_line3_agent_link`] | `allow_line3_agent` |
//! | [`send_live_test_notification`], [`export_sanitized_case`], [`backup_confidence_and_verify`], [`sensor_sheet_context`] | `allow_console_exports_and_verify` |
//!
//! | Manual Black Box inspection | `allow_blackbox_spot_audit` |
//! | Private resource plan replacement | `allow_resource_tuning` |
//!
//! **Nothing secret comes back.** No token, verifier, device code, external agent secret, notification
//! topic or private key is in anything returned here, in an error (fixed codes only) or in a
//! `Debug`. Nothing here can act: a signed-in model is for advice only, an external agent probe tells the
//! agent nothing, and a test notification is not an alert.
use crate::console_changes::ConsoleChangesSection;
use crate::{Error, Result};
use serde::Serialize;
use spud_ai::escalation::{AgentLinkProbeResult, ExternalAgentConfig, probe_agent_link};
use spud_ai::oauth::{
    DeviceAuthStart, DevicePoll, EXECUTION_AUTHORITY, OAuthClient, OAuthFlow, OAuthProvider, OAuthProvidersConfig, OAuthTokenStore,
    PkceSession,
};
use spud_backup::confidence::{BackupConfidenceCard, BackupConfidenceInput, QuickVerifyReceipt};
use spud_notify::test_notification::TestNotificationReceipt;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Longest an agent probe may take.
pub const MAX_PROBE_SECONDS: u64 = 8;
/// Longest a backup check may take.
pub const MAX_VERIFY_SECONDS: u64 = 30;
/// Most sign-ins under way at once (one per provider).
pub const MAX_PENDING_SIGN_INS: usize = 16;

fn gate(on: bool, off: &'static str) -> Result<()> {
    if on { Ok(()) } else { Err(Error::new(off)) }
}

// ------------------------------------------------------------------ Wave 26C

#[path = "live_console_studio.rs"]
mod studio;
pub use studio::{PASTE_REDIRECT, UiBlackboxAudit, UiProviderStudio};

// ------------------------------------------------------------------ Wave 35H-Wire

/// Actions & Quarantine over the manager's quarantine engine (`allow_quarantine_actions`).
#[path = "live_console_quarantine.rs"]
pub(crate) mod quarantine;
pub use quarantine::UiQuarantineActions;
/// A case as a sanitized community learning case (on [`UiCaseExport`]).
#[path = "live_console_community.rs"]
mod community;

// ------------------------------------------------------------------ OAuth

/// The sign-ins: the providers, their tokens' store, and the sign-ins under way, which stay here
/// (a PKCE verifier and a device code never go to the console).
pub struct OAuthBridge {
    providers: Mutex<Vec<OAuthProvider>>,
    store: Arc<OAuthTokenStore>,
    roots: rustls::RootCertStore,
    static_file: Option<std::path::PathBuf>,
    keys_dir: Option<std::path::PathBuf>,
    pkce: Mutex<Vec<PkceSession>>,
    device: Mutex<Vec<DeviceAuthStart>>,
    /// Each provider's disconnects, counted. A sign-in notes the count before it waits on the
    /// provider and keeps its tokens only if the count is the same then: a disconnect made while
    /// it waited is never undone. Tokens are kept, and forgotten, under this lock.
    disconnects: Mutex<BTreeMap<String, u64>>,
}

impl std::fmt::Debug for OAuthBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<String> = self
            .providers
            .lock()
            .map(|list| list.iter().map(|p| p.id().to_owned()).collect())
            .unwrap_or_default();
        f.debug_struct("OAuthBridge").field("providers", &ids).finish_non_exhaustive()
    }
}

/// One provider as the console shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OAuthStatus {
    pub provider_id: String,
    pub label: String,
    /// `pkce` or `device`.
    pub flow: &'static str,
    /// The owner can sign in (its client id is set).
    pub ready: bool,
    pub signed_in: bool,
    pub expires_at: Option<i64>,
    pub can_refresh: bool,
    /// Always `none`.
    pub execution_authority: &'static str,
}

/// Where to send the owner's browser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PkceStarted {
    pub provider_id: String,
    pub authorize_url: String,
    pub expires_at: i64,
}

/// What to show the owner for a device code sign-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeviceStarted {
    pub provider_id: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_at: i64,
    pub interval_secs: i64,
}

/// How a device code sign-in stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeviceProgress {
    /// Ask again in so many seconds.
    Pending { retry_in: i64 },
    /// Signed in; the tokens are kept.
    SignedIn,
    Denied,
    Expired,
}

impl OAuthBridge {
    /// With `[console_changes] allow_external_models` and a `model_keys_dir`, where the tokens are
    /// kept. `roots` are what a provider's certificate is checked against.
    pub fn open(section: &ConsoleChangesSection, providers: &OAuthProvidersConfig, roots: rustls::RootCertStore) -> Result<Self> {
        gate(section.allow_external_models, "external_models_off")?;
        let dir = section.model_keys_dir.as_deref().ok_or(Error::new("model_keys_off"))?;
        let store = Arc::new(OAuthTokenStore::open(dir)?);
        Ok(OAuthBridge {
            providers: Mutex::new(providers.catalog()?),
            store,
            roots,
            static_file: None,
            keys_dir: Some(dir.to_owned()),
            pkce: Mutex::new(Vec::new()),
            device: Mutex::new(Vec::new()),
            disconnects: Mutex::new(BTreeMap::new()),
        })
    }

    /// Open from the merged static `oauth-providers.toml` (if any) and console-saved
    /// `model_keys_dir/oauth-apps.toml`.
    pub fn open_with_file(
        section: &ConsoleChangesSection,
        static_file: Option<&Path>,
        roots: rustls::RootCertStore,
    ) -> Result<Self> {
        gate(section.allow_external_models, "external_models_off")?;
        let dir = section.model_keys_dir.as_deref().ok_or(Error::new("model_keys_off"))?;
        let merged = OAuthProvidersConfig::load_merged(static_file, Some(dir))?;
        let store = Arc::new(OAuthTokenStore::open(dir)?);
        Ok(OAuthBridge {
            providers: Mutex::new(merged.catalog()?),
            store,
            roots,
            static_file: static_file.map(Path::to_owned),
            keys_dir: Some(dir.to_owned()),
            pkce: Mutex::new(Vec::new()),
            device: Mutex::new(Vec::new()),
            disconnects: Mutex::new(BTreeMap::new()),
        })
    }

    /// From what is checked already.
    pub fn with(providers: Vec<OAuthProvider>, store: Arc<OAuthTokenStore>, roots: rustls::RootCertStore) -> Self {
        OAuthBridge {
            providers: Mutex::new(providers),
            store,
            roots,
            static_file: None,
            keys_dir: None,
            pkce: Mutex::new(Vec::new()),
            device: Mutex::new(Vec::new()),
            disconnects: Mutex::new(BTreeMap::new()),
        }
    }

    /// The tokens' store, for a signed-in model ([`spud_ai::inference::http::OAuthChatTarget`]).
    pub fn store(&self) -> &Arc<OAuthTokenStore> {
        &self.store
    }

    /// The roots this bridge verifies provider certificates against.
    pub fn roots(&self) -> &rustls::RootCertStore {
        &self.roots
    }

    /// Save or update a public OAuth app configuration in `model_keys_dir/oauth-apps.toml`
    /// (`0600`, atomic) and update this bridge's live provider list immediately.
    /// Any pending sign-in for the updated provider is cleared so stale sessions cannot finish.
    pub fn save_console_app(&self, entry: spud_ai::oauth::OAuthProviderConfig) -> Result<()> {
        let dir = self.keys_dir.as_deref().ok_or(Error::new("model_keys_off"))?;
        let id = entry.id.clone();
        {
            let mut list = self.providers.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
            let updated = OAuthProvidersConfig::save_console_app(dir, self.static_file.as_deref(), entry)?;
            *list = updated;
        }
        // Invalidate any in-flight sign-in for the reconfigured provider without holding `providers`.
        let mut counts = self.disconnects.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
        let count = counts.entry(id.clone()).or_insert(0);
        *count = count.saturating_add(1);
        let _ = take(&self.pkce, &id, PkceSession::provider_id);
        let _ = take(&self.device, &id, DeviceAuthStart::provider_id);
        Ok(())
    }

    /// The device sign-in under way for `id`, as the owner is shown it: the short code, where to
    /// type it, and when it lapses. Never the device code. `None` when none is under way.
    pub fn device_pending(&self, id: &str) -> Option<DeviceStarted> {
        let list = self.device.lock().ok()?;
        list.iter().find(|d| d.provider_id() == id).map(|d| DeviceStarted {
            provider_id: id.to_owned(),
            user_code: d.user_code().to_owned(),
            verification_uri: d.verification_uri().to_owned(),
            verification_uri_complete: d.verification_uri_complete().map(str::to_owned),
            expires_at: d.expires_at(),
            interval_secs: d.interval_secs(),
        })
    }

    /// The live PKCE sign-in under way for `id`: its authorize URL and expiry, if not expired.
    pub fn pkce_pending(&self, id: &str, now: i64) -> Option<(String, i64)> {
        let list = self.pkce.lock().ok()?;
        list.iter()
            .find(|s| s.provider_id() == id && s.expires_at() > now)
            .map(|s| (s.authorize_url().to_owned(), s.expires_at()))
    }

    /// Constant-time match of a returned PKCE callback query string against any live pending PKCE
    /// session. Returns only the matching provider id, never a verifier or state.
    pub fn match_pkce_callback(&self, query: &str) -> Option<String> {
        let state = extract_callback_state(query)?;
        let now = unix_now();
        let list = self.pkce.lock().ok()?;
        let mut matched: Option<String> = None;
        for session in list.iter() {
            if session.expires_at() > now && session.state_matches(&state) && matched.is_none() {
                matched = Some(session.provider_id().to_owned());
            }
        }
        matched
    }

    fn providers_snapshot(&self) -> Result<Vec<OAuthProvider>> {
        let list = self.providers.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
        Ok(list.clone())
    }

    fn provider(&self, id: &str) -> Result<OAuthProvider> {
        let list = self.providers.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
        list.iter().find(|p| p.id() == id).cloned().ok_or(Error::new("oauth_unknown_provider"))
    }

    /// How many times a provider was disconnected so far.
    fn disconnects(&self, id: &str) -> Result<u64> {
        let counts = self.disconnects.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
        Ok(counts.get(id).copied().unwrap_or(0))
    }

    /// Keep a sign-in's tokens (`save`) only if the provider was not disconnected since `seen`
    /// ([`Self::disconnects`]); refused (`oauth_disconnected`) otherwise, and nothing is kept.
    fn save_unless_disconnected(&self, id: &str, seen: u64, save: impl FnOnce() -> Result<()>) -> Result<()> {
        let counts = self.disconnects.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
        if counts.get(id).copied().unwrap_or(0) != seen {
            return Err(Error::new("oauth_disconnected"));
        }
        save()
    }

    /// Take the sign-in under way for `id` out of `list`, with the provider's disconnect count
    /// of that same moment. The count's lock is taken first and held while the item is taken
    /// (the order [`oauth_disconnect`] takes them in, so neither waits on the other forever):
    /// no disconnect can come between the two, so one that comes after is always seen when the
    /// tokens are kept ([`Self::save_unless_disconnected`]).
    fn take_checked<T>(&self, list: &Mutex<Vec<T>>, id: &str, provider: impl Fn(&T) -> &str) -> Result<(T, u64)> {
        let counts = self.disconnects.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
        let item = take(list, id, provider)?;
        Ok((item, counts.get(id).copied().unwrap_or(0)))
    }

    /// Put a device sign-in under way (back) in its list, only if the provider was not
    /// disconnected since `seen`: a disconnect made while the provider was asked is never undone.
    fn keep_unless_disconnected<T>(
        &self,
        list: &Mutex<Vec<T>>,
        item: T,
        seen: u64,
        provider: impl Fn(&T) -> &str,
        expires_at: impl Fn(&T) -> i64,
        now: i64,
    ) -> Result<()> {
        let id = provider(&item).to_owned();
        self.save_unless_disconnected(&id, seen, || keep(list, item, provider, expires_at, now))
    }

    fn client(&self, id: &str) -> Result<OAuthClient> {
        Ok(OAuthClient::new(self.provider(id)?, self.roots.clone())?)
    }

    fn status(&self, provider: &OAuthProvider) -> Result<OAuthStatus> {
        let tokens = self.store.load(provider.id())?;
        Ok(OAuthStatus {
            provider_id: provider.id().to_owned(),
            label: provider.label().to_owned(),
            flow: match provider.flow() {
                OAuthFlow::Pkce => "pkce",
                OAuthFlow::Device => "device",
            },
            ready: provider.is_ready(),
            signed_in: tokens.is_some(),
            expires_at: tokens.as_ref().and_then(|t| t.expires_at()),
            can_refresh: tokens.as_ref().is_some_and(|t| t.can_refresh()),
            execution_authority: EXECUTION_AUTHORITY,
        })
    }
}

/// Keep one item per provider, replacing an earlier one, at most [`MAX_PENDING_SIGN_INS`]. Those
/// whose time ran out (`expires_at` not after `now`) are let go first: they can never finish.
fn keep<T>(list: &Mutex<Vec<T>>, item: T, provider: impl Fn(&T) -> &str, expires_at: impl Fn(&T) -> i64, now: i64) -> Result<()> {
    let mut list = list.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
    let id = provider(&item).to_owned();
    list.retain(|t| provider(t) != id && expires_at(t) > now);
    if list.len() >= MAX_PENDING_SIGN_INS {
        return Err(Error::new("oauth_too_many_sign_ins"));
    }
    list.push(item);
    Ok(())
}

fn take<T>(list: &Mutex<Vec<T>>, id: &str, provider: impl Fn(&T) -> &str) -> Result<T> {
    let mut list = list.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
    let at = list.iter().position(|t| provider(t) == id).ok_or(Error::new("oauth_no_sign_in_under_way"))?;
    Ok(list.remove(at))
}

/// Begin a browser sign-in: the URL to send the owner to. The verifier stays here.
pub fn oauth_start_pkce(bridge: &OAuthBridge, provider_id: &str, redirect_uri: &str, now: i64) -> Result<PkceStarted> {
    let seen = bridge.disconnects(provider_id)?;
    let provider = bridge.provider(provider_id)?;
    let session = PkceSession::start(&provider, redirect_uri, now)?;
    let started =
        PkceStarted { provider_id: provider_id.to_owned(), authorize_url: session.authorize_url().to_owned(), expires_at: session.expires_at() };
    bridge.keep_unless_disconnected(&bridge.pkce, session, seen, PkceSession::provider_id, PkceSession::expires_at, now)?;
    Ok(started)
}

/// Finish a browser sign-in with what the browser brought back; the tokens are kept. The sign-in
/// under way is used up, whatever comes of it.
pub async fn oauth_finish_pkce(bridge: &OAuthBridge, provider_id: &str, returned_state: &str, code: &str, now: i64) -> Result<OAuthStatus> {
    let (session, seen) = bridge.take_checked(&bridge.pkce, provider_id, PkceSession::provider_id)?;
    let client = bridge.client(provider_id)?;
    let tokens = client.finish_pkce(session, returned_state, code, now).await?;
    bridge.save_unless_disconnected(provider_id, seen, || Ok(bridge.store.save(&tokens)?))?;
    bridge.status(client.provider())
}

/// Begin a device code sign-in: the short code for the owner to type. The device code stays here.
pub async fn oauth_start_device(bridge: &OAuthBridge, provider_id: &str, now: i64) -> Result<DeviceStarted> {
    // Counted before the provider is asked: a disconnect while it answers ends this sign-in.
    let seen = bridge.disconnects(provider_id)?;
    let start = bridge.client(provider_id)?.start_device(now).await?;
    let started = DeviceStarted {
        provider_id: provider_id.to_owned(),
        user_code: start.user_code().to_owned(),
        verification_uri: start.verification_uri().to_owned(),
        verification_uri_complete: start.verification_uri_complete().map(str::to_owned),
        expires_at: start.expires_at(),
        interval_secs: start.interval_secs(),
    };
    bridge.keep_unless_disconnected(&bridge.device, start, seen, DeviceAuthStart::provider_id, DeviceAuthStart::expires_at, now)?;
    Ok(started)
}

/// Ask once whether the owner has agreed; signed in, the tokens are kept. A sign-in that ended
/// (granted, denied, expired, or refused) is no longer under way.
pub async fn oauth_poll_device(bridge: &OAuthBridge, provider_id: &str, now: i64) -> Result<DeviceProgress> {
    let (mut start, seen) = bridge.take_checked(&bridge.device, provider_id, DeviceAuthStart::provider_id)?;
    let client = bridge.client(provider_id)?;
    let polled = client.poll_device_token(&mut start, now).await;
    // Disconnected while the provider was asked: the sign-in is over, whatever it answered.
    let put_back =
        |start| bridge.keep_unless_disconnected(&bridge.device, start, seen, DeviceAuthStart::provider_id, DeviceAuthStart::expires_at, now);
    let polled = match polled {
        Ok(polled) => polled,
        Err(e) => {
            // Only a provider that could not be reached may be asked again.
            if e.is("oauth_transport_failed") {
                put_back(start)?;
            }
            return Err(e.into());
        }
    };
    Ok(match polled {
        DevicePoll::Pending { retry_in } => {
            put_back(start)?;
            DeviceProgress::Pending { retry_in }
        }
        DevicePoll::Granted(tokens) => {
            bridge.save_unless_disconnected(provider_id, seen, || Ok(bridge.store.save(&tokens)?))?;
            DeviceProgress::SignedIn
        }
        DevicePoll::Denied => DeviceProgress::Denied,
        DevicePoll::Expired => DeviceProgress::Expired,
    })
}

/// Forget a provider's tokens (wiped, then removed) and any sign-in under way. `false` where the
/// owner was not signed in.
pub fn oauth_disconnect(bridge: &OAuthBridge, provider_id: &str) -> Result<bool> {
    bridge.provider(provider_id)?;
    // Counted first, under the lock tokens are kept under: a sign-in still waiting on the
    // provider keeps nothing once it is back.
    let mut counts = bridge.disconnects.lock().map_err(|_| Error::new("oauth_sign_in_failed"))?;
    let count = counts.entry(provider_id.to_owned()).or_insert(0);
    *count = count.saturating_add(1);
    let _ = take(&bridge.pkce, provider_id, PkceSession::provider_id);
    let _ = take(&bridge.device, provider_id, DeviceAuthStart::provider_id);
    Ok(bridge.store.disconnect(provider_id)?)
}

/// Every provider, and whether the owner is signed in to it.
pub fn oauth_status_list(bridge: &OAuthBridge) -> Result<Vec<OAuthStatus>> {
    let list = bridge.providers_snapshot()?;
    list.iter().map(|p| bridge.status(p)).collect()
}

fn percent_decode_form(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match *bytes.get(i)? {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
                let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Extract a unique, non-empty `state` from a bounded PKCE callback query string that also carries
/// a unique non-empty `code`, no `error`, and only standard benign OIDC metadata parameters
/// (mirroring `spud_ai::oauth::OAuthClient::finish_pkce_paste`).
fn extract_callback_state(query: &str) -> Option<String> {
    const MAX_CODE_LEN: usize = 2048;
    const MAX_OIDC_META_LEN: usize = 512;
    if query.is_empty() || query.len() > 4096 || query.contains('#') {
        return None;
    }
    let mut state: Option<String> = None;
    let mut has_code = false;
    let mut count = 0usize;
    for pair in query.split('&') {
        count += 1;
        if count > 32 {
            return None;
        }
        let (k, v) = pair.split_once('=')?;
        let key = percent_decode_form(k)?;
        let val = percent_decode_form(v)?;
        match key.as_str() {
            "code" => {
                if has_code || val.is_empty() || val.len() > MAX_CODE_LEN || !val.bytes().all(|b| b.is_ascii_graphic()) {
                    return None;
                }
                has_code = true;
            }
            "state" => {
                if state.is_some() || val.is_empty() || val.len() > MAX_CODE_LEN || !val.bytes().all(|b| b.is_ascii_graphic()) {
                    return None;
                }
                state = Some(val);
            }
            "iss" | "scope" | "client_id" | "session_state" | "authuser" | "prompt" | "hd" => {
                if val.len() > MAX_OIDC_META_LEN || !val.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
                    return None;
                }
            }
            _ => return None,
        }
    }
    has_code.then_some(state).flatten()
}

// ------------------------------------------------------------------ line 3's external agent

/// Test line 3's external agent: is it there, does it take the secret. It is told nothing, the
/// test does not count against its hour, and it takes at most [`MAX_PROBE_SECONDS`].
///
/// Checked first exactly as line 3's choice is ([`check_line3`]), and nothing is sent unless it
/// passes: a `model_keys_dir`, the secret the owner-only file `line3-<sha256>.key` in it whose
/// content has that sha256, no `ca_file`, and an address, timeout and hourly cap that pass theirs.
/// No other file is ever read here, so the probe can disclose no other secret.
///
/// [`check_line3`]: crate::console_changes::extensions::check_line3
pub async fn probe_line3_agent_link(
    section: &ConsoleChangesSection,
    config: &ExternalAgentConfig,
    roots: rustls::RootCertStore,
    now: i64,
) -> Result<AgentLinkProbeResult> {
    gate(section.allow_line3_agent, "line3_agent_off")?;
    let choice = spud_ai::escalation::Line3TargetMode::ExternalAgentWebhook(config.clone());
    crate::console_changes::extensions::check_line3(&choice, None, section.model_keys_dir.as_deref()).map_err(Error::new)?;
    let probe = probe_agent_link(config, roots, now);
    Ok(tokio::time::timeout(Duration::from_secs(MAX_PROBE_SECONDS), probe).await.unwrap_or(AgentLinkProbeResult {
        reachable: false,
        http_status: None,
        latency_ms: MAX_PROBE_SECONDS * 1000,
        error_code: Some("external_agent_timeout"),
    }))
}

// ------------------------------------------------------------------ a test notification

/// Send one labelled test message through `transport` (the one that publishes to `cfg`'s topic).
/// The receipt says whether the provider took it, and never that the phone received it.
pub fn send_live_test_notification(
    section: &ConsoleChangesSection,
    cfg: &spud_notify::config::NotifyConfig,
    transport: &dyn spud_notify::outbox::Transport,
    label: Option<&str>,
) -> Result<TestNotificationReceipt> {
    gate(section.allow_console_exports_and_verify, "console_exports_off")?;
    let receipt = spud_notify::test_notification::send_test_notification(cfg, transport, label)?;
    // Honest by construction: a provider's acceptance is not the phone's.
    if receipt.phone_delivery_verified {
        return Err(Error::new("phone_delivery_unverifiable"));
    }
    Ok(receipt)
}

/// [`send_live_test_notification`] over the manager's own publisher.
pub fn send_live_test_notification_http(
    section: &ConsoleChangesSection,
    cfg: &spud_notify::config::NotifyConfig,
    label: Option<&str>,
) -> Result<TestNotificationReceipt> {
    gate(section.allow_console_exports_and_verify, "console_exports_off")?;
    let transport = crate::publication::HttpTransport::new(cfg.clone())?;
    send_live_test_notification(section, cfg, &transport, label)
}

// ------------------------------------------------------------------ a sanitized export

/// How an export is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Html,
}

/// A sanitized case, checked for leaks after it was rendered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportedCase {
    Json(Vec<u8>),
    Html(String),
}

/// One case, sanitized with a fresh random salt (32 bytes; never reused), as JSON or as one HTML
/// page. Refused (`sanitized_export_leak`) when a name of the case or a private pattern is still
/// in what was rendered: nothing is given then.
pub fn export_sanitized_case(
    section: &ConsoleChangesSection,
    queue: &spud_cases::queue::ReadOnlyQueue,
    archive: bool,
    case_id: &str,
    format: ExportFormat,
) -> Result<ExportedCase> {
    gate(section.allow_console_exports_and_verify, "console_exports_off")?;
    let salt = spud_ai::util::fresh_salt()?;
    let export = spud_cases::sanitized_export::export_from_case_id(queue, archive, case_id, &salt)?;
    render(&export, format)
}

fn render(export: &spud_cases::sanitized_export::SanitizedIncidentExport, format: ExportFormat) -> Result<ExportedCase> {
    Ok(match format {
        ExportFormat::Json => ExportedCase::Json(export.to_json_bytes()?),
        ExportFormat::Html => ExportedCase::Html(export.to_standalone_html()?),
    })
}

// ------------------------------------------------------------------ the backups

/// How much the backups can be trusted, and what their newest bundle is worth.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BackupCheck {
    pub card: BackupConfidenceCard,
    /// `None` without a backup directory, or when the check could not be carried out.
    pub verify: Option<QuickVerifyReceipt>,
    /// Why the check could not be carried out (no time, nothing there): says nothing of the backup.
    pub verify_error: Option<&'static str>,
}

/// The confidence card of the backup posture (none known: the card says so), and, with a backup
/// directory, a read-only check of its newest bundle within `timeout` (at most
/// [`MAX_VERIFY_SECONDS`]). Nothing is written.
pub fn backup_confidence_and_verify(
    section: &ConsoleChangesSection,
    posture: Option<&spud_backup::posture::BackupPosture>,
    backup_dir: Option<&Path>,
    now: i64,
    timeout: Duration,
) -> Result<BackupCheck> {
    gate(section.allow_console_exports_and_verify, "console_exports_off")?;
    let card = match posture {
        Some(posture) => spud_backup::confidence::from_posture(posture, now),
        None => spud_backup::confidence::assess_confidence(&BackupConfidenceInput::default(), now),
    };
    let (verify, verify_error) = match backup_dir {
        None => (None, None),
        Some(dir) => {
            let limit = timeout.min(Duration::from_secs(MAX_VERIFY_SECONDS));
            let budget = spud_backup::Budget::after(Arc::new(spud_backup::SystemClock), limit);
            match spud_backup::confidence::verify_latest_bundle_readonly(dir, &budget) {
                Ok(receipt) => (Some(receipt), None),
                Err(e) => (None, Some(e.code())),
            }
        }
    };
    Ok(BackupCheck { card, verify, verify_error })
}

// ------------------------------------------------------------------ a sensor sheet

/// Where a sensor reaches the gateway, and the gateway key it pins. No private key is read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SensorSheetContext {
    /// The address the gateway listens on; `None` when it listens on every address (the owner
    /// fills in the one the sensor uses).
    pub host: Option<String>,
    pub port: u16,
    /// The sha256 of the gateway certificate's public key (its SPKI pin), lowercase hex.
    pub key_sha256: String,
}

/// The sensor sheet's context from the gateway's configuration file.
pub fn sensor_sheet_context(section: &ConsoleChangesSection, gateway_config: &Path) -> Result<SensorSheetContext> {
    gate(section.allow_console_exports_and_verify, "console_exports_off")?;
    sheet_of(&crate::gateway_listen::Config::load(gateway_config)?)
}

fn sheet_of(config: &crate::gateway_listen::Config) -> Result<SensorSheetContext> {
    let address: std::net::SocketAddr = config.listen.parse().map_err(|_| Error::new("gateway_config"))?;
    let (pem, _) = spud_store::fs::read_trusted_config(&config.certificate_file, 65_536)?;
    let certs = spud_wire::tls::certs_from_pem(&pem).map_err(|_| Error::new("gateway_certificate"))?;
    let leaf = certs.first().ok_or(Error::new("gateway_certificate"))?;
    let pin = spud_wire::tls::SpkiPin::from_cert(leaf).map_err(|_| Error::new("gateway_certificate"))?;
    Ok(SensorSheetContext {
        host: (!address.ip().is_unspecified()).then(|| address.ip().to_string()),
        port: address.port(),
        key_sha256: pin.to_hex(),
    })
}

// ------------------------------------------------------------------ the console's own bridges

/// Longest one call of a bridge may wait on the network: within the console's time for one
/// request, so a page is never left waiting on a provider.
pub const UI_CALL_SECONDS: u64 = 10;
const _: () = assert!(UI_CALL_SECONDS < spud_console::server::REQUEST_SECONDS);

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Run `work` to its end on a thread of its own, with a runtime of its own, within
/// [`UI_CALL_SECONDS`]: never `block_on` on the thread that called, whatever runtime that thread
/// is in. `None` when the time ran out or no runtime could be made.
fn on_own_thread<T: Send>(work: impl std::future::Future<Output = T> + Send) -> Option<T> {
    on_own_thread_within(UI_CALL_SECONDS, work)
}

/// [`on_own_thread`] within `seconds`.
fn on_own_thread_within<T: Send>(seconds: u64, work: impl std::future::Future<Output = T> + Send) -> Option<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
                runtime.block_on(async { tokio::time::timeout(Duration::from_secs(seconds), work).await.ok() })
            })
            .join()
            .ok()
            .flatten()
    })
}

fn bridge_error(e: &Error) -> spud_console::bridges::BridgeError {
    spud_console::bridges::BridgeError(e.code())
}

/// Sign-in at model providers, for the console (`oauth_providers_file` + console-saved
/// `oauth-apps.toml` with `allow_external_models`). Supports both device-code and PKCE flows
/// (with paste-back or console callback confirmation).
pub struct UiOAuth {
    bridge: Arc<OAuthBridge>,
}

impl UiOAuth {
    /// Wrap a shared [`OAuthBridge`] (shared with [`UiProviderStudio`] so saved apps and pending
    /// sign-ins stay consistent across both cards).
    pub(super) fn from_bridge(bridge: Arc<OAuthBridge>) -> Self {
        UiOAuth { bridge }
    }
}

impl spud_console::bridges::OAuthUiBridge for UiOAuth {
    fn providers(&self) -> Vec<spud_console::bridges::OAuthProvider> {
        use spud_console::bridges::{OAuthFlow as Flow, OAuthPending, OAuthProvider as Shown};
        let now = unix_now();
        oauth_status_list(&self.bridge)
            .unwrap_or_default()
            .into_iter()
            .map(|s| {
                let pending = self
                    .bridge
                    .device_pending(&s.provider_id)
                    .map(|d| OAuthPending {
                        verification_uri: d.verification_uri,
                        user_code: Some(d.user_code),
                        expires_in_secs: u64::try_from(d.expires_at.saturating_sub(now)).unwrap_or(0),
                    })
                    .or_else(|| {
                        self.bridge.pkce_pending(&s.provider_id, now).map(|(uri, exp)| OAuthPending {
                            verification_uri: uri,
                            user_code: None,
                            expires_in_secs: u64::try_from(exp.saturating_sub(now)).unwrap_or(0),
                        })
                    });
                Shown {
                    flow: if s.flow == "pkce" { Flow::Pkce } else { Flow::Device },
                    connected: s.signed_in,
                    account: None,
                    pending,
                    id: s.provider_id,
                    name: s.label,
                }
            })
            .collect()
    }

    fn start(&self, provider: &str) -> std::result::Result<spud_console::bridges::OAuthPending, spud_console::bridges::BridgeError> {
        let seen = self.bridge.disconnects(provider).map_err(|e| bridge_error(&e))?;
        let app = self.bridge.provider(provider).map_err(|e| bridge_error(&e))?;
        let now = unix_now();
        match app.flow() {
            OAuthFlow::Device => {
                let started = on_own_thread(oauth_start_device(&self.bridge, provider, now))
                    .ok_or(spud_console::bridges::BridgeError("oauth_timeout"))?
                    .map_err(|e| bridge_error(&e))?;
                Ok(spud_console::bridges::OAuthPending {
                    verification_uri: started.verification_uri,
                    user_code: Some(started.user_code),
                    expires_in_secs: u64::try_from(started.expires_at.saturating_sub(now)).unwrap_or(0),
                })
            }
            OAuthFlow::Pkce => {
                let redirect = app.redirect_uri().unwrap_or(PASTE_REDIRECT);
                let session = PkceSession::start_with_mode(&app, redirect, spud_ai::oauth::PkceMode::PasteCode, now)
                    .map_err(|e| spud_console::bridges::BridgeError(e.code()))?;
                let pending = spud_console::bridges::OAuthPending {
                    verification_uri: session.authorize_url().to_owned(),
                    user_code: None,
                    expires_in_secs: u64::try_from(session.expires_at().saturating_sub(now)).unwrap_or(0),
                };
                self.bridge
                    .keep_unless_disconnected(&self.bridge.pkce, session, seen, PkceSession::provider_id, PkceSession::expires_at, now)
                    .map_err(|e| bridge_error(&e))?;
                Ok(pending)
            }
        }
    }

    fn finish_paste(&self, provider: &str, pasted: &str) -> std::result::Result<spud_console::bridges::OAuthPoll, spud_console::bridges::BridgeError> {
        let app = self.bridge.provider(provider).map_err(|e| bridge_error(&e))?;
        if app.flow() != OAuthFlow::Pkce {
            return Err(spud_console::bridges::BridgeError("oauth_wrong_flow"));
        }
        let (session, seen) = self.bridge.take_checked(&self.bridge.pkce, provider, PkceSession::provider_id).map_err(|e| bridge_error(&e))?;
        let client = self.bridge.client(provider).map_err(|e| bridge_error(&e))?;
        let tokens = on_own_thread(client.finish_pkce_paste(session, pasted, unix_now()))
            .ok_or(spud_console::bridges::BridgeError("oauth_timeout"))?
            .map_err(|e| spud_console::bridges::BridgeError(e.code()))?;
        self.bridge.save_unless_disconnected(provider, seen, || Ok(self.bridge.store.save(&tokens)?)).map_err(|e| bridge_error(&e))?;
        Ok(spud_console::bridges::OAuthPoll::Connected)
    }

    fn poll(&self, provider: &str) -> std::result::Result<spud_console::bridges::OAuthPoll, spud_console::bridges::BridgeError> {
        use spud_console::bridges::OAuthPoll;
        let app = self.bridge.provider(provider).map_err(|e| bridge_error(&e))?;
        if app.flow() != OAuthFlow::Device {
            return Err(spud_console::bridges::BridgeError("oauth_wrong_flow"));
        }
        let polled = on_own_thread(oauth_poll_device(&self.bridge, provider, unix_now()))
            .ok_or(spud_console::bridges::BridgeError("oauth_timeout"))?
            .map_err(|e| bridge_error(&e))?;
        Ok(match polled {
            DeviceProgress::Pending { .. } => OAuthPoll::Pending,
            DeviceProgress::SignedIn => OAuthPoll::Connected,
            DeviceProgress::Denied => OAuthPoll::Denied,
            DeviceProgress::Expired => OAuthPoll::Expired,
        })
    }

    fn disconnect(&self, provider: &str) -> std::result::Result<(), spud_console::bridges::BridgeError> {
        oauth_disconnect(&self.bridge, provider).map(|_| ()).map_err(|e| bridge_error(&e))
    }
}

/// Line 3's external agent, for the console (`allow_line3_agent_probe`): what is in force, read
/// from the manager's state, and one test of an address with the secret the console hands over.
/// The secret is written for the test alone, owner-only, in a folder of its own inside
/// `model_keys_dir`, and removed when the test is over; it is checked as line 3's own secret is
/// ([`probe_line3_agent_link`]).
pub struct UiAgentLink {
    reader: crate::live_console::LiveReader,
    section: Arc<ConsoleChangesSection>,
}

impl UiAgentLink {
    pub(super) fn new(reader: crate::live_console::LiveReader, section: Arc<ConsoleChangesSection>) -> Self {
        UiAgentLink { reader, section }
    }
}

/// A folder for one test's secret, removed with what is in it when this is dropped.
struct ProbeFolder(std::path::PathBuf);

impl ProbeFolder {
    /// In `inside`, which is made owner-only (`0700`) if it is not there yet, and is otherwise
    /// used only when it is a folder of this account's that no one else can open, and not a link
    /// (`console_files_dir_not_private`): a secret is never written where another could read it.
    fn new(inside: &Path) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        spud_store::fs::ensure_private_dir(inside).map_err(|_| Error::new("console_files_dir_not_private"))?;
        let salt = spud_ai::util::fresh_salt().map_err(|_| Error::new("line3_probe_folder"))?;
        let name: String = salt.iter().take(8).map(|b| format!("{b:02x}")).collect();
        let path = inside.join(format!(".line3-probe-{name}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|_| Error::new("line3_probe_folder"))?;
        Ok(ProbeFolder(path))
    }
}

impl Drop for ProbeFolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl spud_console::bridges::AgentLinkUiBridge for UiAgentLink {
    fn current(&self) -> Option<spud_console::owner_requests::Line3Target> {
        line3_in_force(&self.reader)
    }

    fn test(&self, probe: &spud_console::bridges::AgentLinkProbe) -> spud_console::bridges::AgentLinkResult {
        use std::io::Write;
        // A new file in a folder made a moment ago (`create_new`: never through a link).
        use std::os::unix::fs::OpenOptionsExt;
        let refused = |code: &str| spud_console::bridges::AgentLinkResult { reachable: false, status: None, latency_ms: 0, error_code: Some(code.to_owned()) };
        if !self.section.allow_line3_agent {
            return refused("line3_agent_off");
        }
        let Some(keys) = self.section.model_keys_dir.as_deref() else { return refused("model_keys_off") };
        let Some(secret) = probe.secret.as_ref() else { return refused("line3_secret_missing") };
        let folder = match ProbeFolder::new(keys) {
            Ok(folder) => folder,
            Err(e) => return refused(e.code()),
        };
        let sha = spud_proto::digest::sha256_hex(secret.as_bytes()).as_str().to_owned();
        let file = folder.0.join(format!("line3-{sha}.key"));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .and_then(|mut f| f.write_all(secret.as_bytes()));
        if written.is_err() {
            return refused("line3_probe_folder");
        }
        let asked = spud_console::owner_requests::ExternalAgent {
            connector: probe.connector,
            url: probe.url.clone(),
            auth: probe.auth,
            secret_sha256: Some(sha),
            per_hour: 1,
        };
        let config = match crate::console_changes::extensions::agent_config(&asked, &folder.0) {
            Ok(config) => config,
            Err(code) => return refused(code),
        };
        // Narrow the trusted key root to the one-use folder. No permission changes.
        let mut section = (*self.section).clone();
        section.model_keys_dir = Some(folder.0.clone());
        let roots = match spud_ai::inference::http::custom::system_roots() {
            Ok(roots) => roots,
            Err(_) => return refused("tls_roots_unavailable"),
        };
        let found = on_own_thread(probe_line3_agent_link(&section, &config, roots, unix_now()));
        drop(folder);
        match found {
            Some(Ok(r)) => spud_console::bridges::AgentLinkResult {
                reachable: r.reachable,
                status: r.http_status,
                latency_ms: r.latency_ms,
                error_code: r.error_code.map(str::to_owned),
            },
            Some(Err(e)) => refused(e.code()),
            None => refused("external_agent_timeout"),
        }
    }
}

/// Line 3's target as the manager holds it in force: the console's choice, or the site's own
/// second model when nothing was chosen. `None` when it cannot be read or named.
pub(crate) fn line3_in_force(reader: &crate::live_console::LiveReader) -> Option<spud_console::owner_requests::Line3Target> {
    use spud_console::live::{LiveReading, LiveSource};
    use spud_console::owner_requests::OwnerRequest;
    let LiveReading::Available(list) = reader.desk_in_force() else { return None };
    let (setting, code) = list.into_iter().find(|(s, _)| s == spud_console::changes::LINE3_AGENT)?;
    match OwnerRequest::parse(&setting, &code) {
        Some(OwnerRequest::Line3(target)) => Some(target),
        _ if code == spud_console::changes::NOT_SET => Some(spud_console::owner_requests::Line3Target::SecondModel),
        _ => None,
    }
}

/// One test notification, for the console (`notify_config_file`): through the manager's own
/// publisher, to the topic of that file.
pub struct UiNotify {
    section: Arc<ConsoleChangesSection>,
    config_file: std::path::PathBuf,
}

impl UiNotify {
    pub(super) fn new(config_file: &Path, section: Arc<ConsoleChangesSection>) -> Self {
        UiNotify { config_file: config_file.to_owned(), section }
    }
}

impl spud_console::bridges::NotifyTestUiBridge for UiNotify {
    fn send_test(&self) -> spud_console::bridges::NotifyTestResult {
        let failed = |code: &str| spud_console::bridges::NotifyTestResult { accepted: false, provider: Some("ntfy".into()), error_code: Some(code.to_owned()) };
        if !self.section.allow_console_exports_and_verify {
            return failed("console_exports_off");
        }
        let cfg = match crate::publication::load_config(&self.config_file) {
            Ok(cfg) => ui_notify_config(cfg),
            Err(e) => return failed(e.code()),
        };
        match send_live_test_notification_http(&self.section, &cfg, Some("console")) {
            Ok(r) if r.provider_accepted => spud_console::bridges::NotifyTestResult { accepted: true, provider: Some("ntfy".into()), error_code: None },
            Ok(_) => failed("notify_not_accepted"),
            Err(e) => failed(e.code()),
        }
    }
}

/// The notification file's settings for one test from the console: its times cut to
/// [`UI_CALL_SECONDS`], so the page's request is never left waiting on the provider (the file
/// allows up to [`spud_notify::config::MAX_REQUEST_TIMEOUT_MS`]). A connection is never given more
/// time than the whole request.
fn ui_notify_config(mut cfg: spud_notify::config::NotifyConfig) -> spud_notify::config::NotifyConfig {
    let cap_ms = UI_CALL_SECONDS * 1000;
    cfg.request_timeout_ms = cfg.request_timeout_ms.min(cap_ms);
    cfg.connect_timeout_ms = cfg.connect_timeout_ms.min(cfg.request_timeout_ms);
    cfg
}

/// A case as one sanitized document, for the console (`allow_case_export`): from the hot queue
/// or the archive, whichever holds it. A case only in a sealed part is not exported.
pub struct UiCaseExport {
    reader: crate::live_console::LiveReader,
}

impl UiCaseExport {
    /// The stores are found through `reader`, and read within its budget.
    pub(super) fn new(reader: crate::live_console::LiveReader) -> Self {
        UiCaseExport { reader }
    }
}

impl spud_console::bridges::CaseExportUiBridge for UiCaseExport {
    fn export(&self, case_id: &str) -> std::result::Result<Option<spud_console::bridges::CaseExport>, spud_console::bridges::BridgeError> {
        use spud_console::bridges::BridgeError;
        use spud_console::live::{CaseStore, LiveReading, LiveSource};
        gate(self.reader.policy.allow_console_exports_and_verify, "console_exports_off").map_err(|e| bridge_error(&e))?;
        let archive = match self.reader.case(case_id) {
            LiveReading::Available(None) => return Ok(None),
            LiveReading::Available(Some(case)) => match case.store {
                CaseStore::Hot => false,
                CaseStore::Archived => true,
                _ => return Err(BridgeError("case_export_sealed")),
            },
            LiveReading::Busy => return Err(BridgeError("store_busy")),
            LiveReading::Unavailable(code) => return Err(BridgeError(code)),
        };
        // Within the reader's budget, as every read of the console's: never a wait or a read
        // without end on the page's request.
        let exported = self.reader.read_case_queue(archive, |queue| export_sanitized_case(&self.reader.policy, queue, archive, case_id, ExportFormat::Json)).map_err(BridgeError)?;
        let ExportedCase::Json(bytes) = exported else {
            return Err(BridgeError("case_export_failed"));
        };
        let document = serde_json::from_slice(&bytes).map_err(|_| BridgeError("case_export_failed"))?;
        Ok(Some(spud_console::bridges::CaseExport { document }))
    }

    /// Offered wherever the case export is (`allow_case_export` with the site's
    /// `allow_console_exports_and_verify`): it reads only, and fails closed.
    fn community_export_enabled(&self) -> bool {
        self.reader.policy.allow_console_exports_and_verify
    }

    fn export_community_case(
        &self,
        req: &spud_console::bridges::CommunityExportRequest,
    ) -> std::result::Result<spud_console::bridges::CommunityExportArtifact, spud_console::bridges::BridgeError> {
        community::community_case(&self.reader, req)
    }

    fn export_community_batch(
        &self,
        req: &spud_console::bridges::CommunityBatchExportRequest,
    ) -> std::result::Result<spud_console::bridges::CommunityBatchExportArtifact, spud_console::bridges::BridgeError> {
        community::community_batch(&self.reader, req)
    }
}

/// The backups, for the console (`backup_dir`): what the posture report says (the console's own
/// `backup_posture_input`, when it names one), and a read-only check of the newest bundle.
pub struct UiBackups {
    section: Arc<ConsoleChangesSection>,
    backup_dir: std::path::PathBuf,
    posture: Option<std::path::PathBuf>,
}

impl UiBackups {
    pub(super) fn new(backup_dir: &Path, posture: Option<&Path>, section: Arc<ConsoleChangesSection>) -> Self {
        UiBackups { backup_dir: backup_dir.to_owned(), posture: posture.map(Path::to_owned), section }
    }

    fn posture(&self) -> Option<spud_backup::posture::BackupPosture> {
        let bytes = spud_store::fs::read_private_file_bounded(self.posture.as_deref()?, 1024 * 1024, spud_store::fs::ModeRule::OwnerOnly).ok()?;
        spud_backup::posture::BackupPosture::parse(&bytes).ok()
    }
}

impl spud_console::bridges::BackupVerifyUiBridge for UiBackups {
    fn facts(&self) -> Option<spud_console::bridges::BackupFacts> {
        gate(self.section.allow_console_exports_and_verify, "console_exports_off").ok()?;
        let card = backup_confidence_and_verify(&self.section, self.posture().as_ref(), None, unix_now(), Duration::ZERO).ok()?.card;
        let age = |s: Option<i64>| s.and_then(|s| u64::try_from(s).ok());
        let facts = spud_console::bridges::BackupFacts {
            newest_backup_age_secs: age(card.last_backup_age_secs),
            last_verify: age(card.last_verify_age_secs).zip(card.last_verify_ok),
            restore_tested_age_secs: age(card.restore_drill_age_secs),
            independent_copy: card.offline_copy_present,
        };
        (facts != spud_console::bridges::BackupFacts::default()).then_some(facts)
    }

    fn verify(&self) -> spud_console::bridges::BackupVerifyResult {
        let failed = |code: &str| spud_console::bridges::BackupVerifyResult { ok: false, checked: 0, failed: 0, error_code: Some(code.to_owned()) };
        match backup_confidence_and_verify(&self.section, None, Some(&self.backup_dir), unix_now(), Duration::from_secs(UI_CALL_SECONDS)) {
            Ok(BackupCheck { verify: Some(r), .. }) => spud_console::bridges::BackupVerifyResult {
                ok: r.verified_ok,
                checked: u32::try_from(r.checked_items).unwrap_or(u32::MAX),
                failed: u32::from(!r.verified_ok),
                error_code: r.failure_code.map(str::to_owned),
            },
            Ok(BackupCheck { verify_error, .. }) => failed(verify_error.unwrap_or("backup_verify_failed")),
            Err(e) => failed(e.code()),
        }
    }
}

/// Only the selected private plan can be replaced. The matching form revision
/// and the writer lock protect against stale browser tabs and concurrent CLI edits.
pub(super) struct UiHostResources {
    reader: crate::live_console::LiveReader,
}

impl UiHostResources {
    pub(super) fn new(reader: crate::live_console::LiveReader) -> Self {
        Self { reader }
    }
}

impl spud_console::bridges::HostResourcesUiBridge for UiHostResources {
    fn save(&self, revision: &str, edit: spud_console::resources::ResourceEdit) -> std::result::Result<(), spud_console::bridges::BridgeError> {
        use spud_console::bridges::BridgeError;
        gate(self.reader.policy.allow_resource_tuning, "resource_tuning_off").map_err(|e| bridge_error(&e))?;
        gate(self.reader.site_matches_manager(), "resource_tuning_off").map_err(|e| bridge_error(&e))?;
        let path = self.reader.state().join(spud_store::HOST_RESOURCES_FILENAME);
        let _guard = spud_store::host_resources::lock_host_resources(&path).map_err(|e| BridgeError(e.code()))?;
        let mut plan = self.reader.read_resources().map_err(|e| bridge_error(&e))?;
        if spud_console::resources::revision(&plan)? != revision {
            return Err(BridgeError("resource_plan_changed"));
        }
        edit.apply(&mut plan)?;
        spud_store::save_host_resources(&path, &plan).map_err(|e| BridgeError(e.code()))
    }
}

// ------------------------------------------------------------------ line 3 auto-decide (Wave 33)

/// Longest an external agent is given when the console asks it about one case (at most its own
/// `timeout_secs`): an agent asking a model in the cloud takes several seconds (about 5 for FXBot
/// asking DeepSeek; 9 seconds before Wave 33 pass 2, 25 in pass 2). Within the bridge's own time
/// for the ask ([`LINE3_CALL_SECONDS`]), which is within the console's time for the answer, the
/// router's and the listener's 20 seconds.
pub(crate) const LINE3_ASK_SECONDS: u64 = 15;
/// Longest the console's thread waits for that ask, the client's own start and the answer's
/// reading included.
pub(crate) const LINE3_CALL_SECONDS: u64 = LINE3_ASK_SECONDS + 1;
const _: () = assert!(LINE3_ASK_SECONDS < LINE3_CALL_SECONDS && LINE3_CALL_SECONDS <= spud_console::bridges::LINE3_DECIDE_SECONDS);

/// What the console asks of an external agent is named so in the packet's scenario.
const LINE3_ASKED_SCENARIO: &str = "console_owner_asked";

/// Line 3 asked about one case from the console (`allow_line3_auto_decide`). Advice only: what it
/// answers is recorded by the console as an advisory ruling (`counted = 0`, actor `line3:<model>`),
/// and nothing here can contain, block, kill or approve anything.
///
/// - With the site's own second model as line 3 no model is called from the console: the model's
///   calls, their hourly budget, spacing and the quiet-host permit are the manager's, in its own
///   store, which the console only reads. Line 3's newest round about the case
///   (`manager_action_rounds`) is read instead, and a case line 3 has not read is one it cannot
///   tell.
/// - With an external agent in force (and `allow_line3_agent`), the agent is asked for its reading
///   of the case, as [`probe_line3_agent_link`] checks it: a packet of the case's id, severity and
///   evidence digest, what the case is (Wave 38A, [`line3_line1`]: the alert's codes, the rule's
///   title, the stored event's details, the playbook's checks, whether the case brought anything
///   new, and line 1's reading) and line 2's reading with its summary and doubts
///   ([`line3_line2_text`]). Every untrusted word is scrubbed first ([`scrub_line3_text`]): no
///   key, password, token, secret, IP address, MAC address or mail address goes, only a mark in
///   its place. The packet is checked for anything that looks like a secret before it leaves,
///   and sends less, down to codes and fixed words, rather than anything refused. Within its own
///   hourly cap, kept here across asks, and within [`LINE3_ASK_SECONDS`]. Its advice decides only
///   by the reading's label it starts with ([`parse_external_disposition`]), and only when it does
///   not contradict itself; otherwise (no label at all included) it cannot tell.
///
/// Refused while the site cannot be verified against the manager's, while the owner has the models
/// paused, and while the manager's health record cannot be read.
pub struct UiLine3AutoDecide {
    reader: crate::live_console::LiveReader,
    section: Arc<ConsoleChangesSection>,
    /// The agent last asked and its hourly cap, so that the cap holds from one ask to the next.
    limit: Mutex<Option<(spud_console::owner_requests::ExternalAgent, spud_ai::escalation::EscalationLimiter)>>,
}

impl UiLine3AutoDecide {
    pub(super) fn new(reader: crate::live_console::LiveReader, section: Arc<ConsoleChangesSection>) -> Self {
        UiLine3AutoDecide { reader, section, limit: Mutex::new(None) }
    }

    fn ask_agent(
        &self,
        agent: &spud_console::owner_requests::ExternalAgent,
        case_id: &str,
        now: f64,
    ) -> std::result::Result<spud_console::bridges::Line3AutoDecision, spud_console::bridges::BridgeError> {
        use spud_console::bridges::BridgeError;
        use spud_console::case_detail::CaseReview;
        use spud_console::live::{LiveReading, LiveSource};
        gate(self.section.allow_line3_agent, "line3_agent_off").map_err(|e| bridge_error(&e))?;
        let label = agent.connector.words();
        // Line 2's reading, when it has one: sent as codes, and what an agreeing answer reads as.
        // A case line 2 has not read is asked about all the same. Its own words (summary and
        // doubts) go too, scrubbed ([`line3_line2_text`]).
        let review = match self.reader.case_review(case_id) {
            LiveReading::Available(review) => review,
            LiveReading::Busy => return Err(BridgeError("manager_busy")),
            LiveReading::Unavailable(code) => return Err(BridgeError(code)),
        };
        let answer = match &review {
            CaseReview::Asked(attempt) => attempt.answer.as_ref().map(|a| (a, attempt.evidence_sha256.as_deref())),
            _ => None,
        };
        let line2 = answer.and_then(|(answer, digest)| match digest {
            Some(digest) if !answer.abstain && line2_reading(&answer.disposition) && spud_ai::util::is_lower_hex(digest, 64) => {
                Some(Line2Reading { disposition: answer.disposition.clone(), confidence: confidence_code(answer.confidence.as_deref()), digest: digest.to_owned() })
            }
            _ => None,
        });
        let case = match self.reader.case(case_id) {
            LiveReading::Available(Some(case)) => case,
            LiveReading::Available(None) => return Err(BridgeError("case_not_found")),
            LiveReading::Busy => return Err(BridgeError("manager_busy")),
            LiveReading::Unavailable(code) => return Err(BridgeError(code)),
        };
        let severity = case.severity.as_deref().and_then(spud_proto::types::Severity::parse).ok_or(BridgeError("case_severity_unknown"))?;
        // What the manager knows besides: the stored event, the playbook's checks, whether the
        // case brought anything new, and line 1's reading. Each read only, and each only when it
        // can be read: a store that is busy or missing leaves its part out, never the ask.
        let event = self.reader.stored_case(case_id).ok().flatten().map(|stored| stored.event);
        let facts = self.line3_facts(case_id);
        let words = Line3Words {
            codes: line3_case_context(&case),
            line1: line3_line1(&case, event.as_ref(), &facts),
            line2: line3_line2_text(answer.map(|(a, _)| a), &case),
        };
        let packet = line3_packet_with_context(case_id, severity, &words, line2.as_ref(), now)?;
        let keys = self.section.model_keys_dir.as_deref().ok_or(BridgeError("model_keys_off"))?;
        let mut config = crate::console_changes::extensions::agent_config(agent, keys).map_err(BridgeError)?;
        let choice = spud_ai::escalation::Line3TargetMode::ExternalAgentWebhook(config.clone());
        crate::console_changes::extensions::check_line3(&choice, None, Some(keys)).map_err(BridgeError)?;
        config.timeout_secs = config.timeout_secs.min(LINE3_ASK_SECONDS);
        let roots = spud_ai::inference::http::custom::system_roots().map_err(|_| BridgeError("tls_roots_unavailable"))?;
        // Made for this ask: a client is never carried from one thread's runtime to another's.
        let link = spud_ai::escalation::ExternalAgentLink::new(config, roots).map_err(|e| BridgeError(e.code()))?;
        self.take_hour(agent, now)?;
        match on_own_thread_within(LINE3_CALL_SECONDS, link.escalate(&packet, now as i64)) {
            Some(Ok(outcome)) => Ok(decision_of_reply(&outcome.reply, line2.as_ref().map(|l| l.disposition.as_str()), label, now)),
            Some(Err(e)) => Err(BridgeError(e.code())),
            None => Err(BridgeError("external_agent_timeout")),
        }
    }

    /// One of the agent's hour, or `escalation_rate_limit`. Another agent starts a new hour.
    fn take_hour(&self, agent: &spud_console::owner_requests::ExternalAgent, now: f64) -> std::result::Result<(), spud_console::bridges::BridgeError> {
        use spud_console::bridges::BridgeError;
        // A limit that cannot be read is a limit that is reached.
        let mut kept = self.limit.lock().map_err(|_| BridgeError("escalation_rate_limit"))?;
        if kept.as_ref().is_none_or(|(asked, _)| asked != agent) {
            let limiter = spud_ai::escalation::EscalationLimiter::new(agent.per_hour).map_err(|e| BridgeError(e.code()))?;
            *kept = Some((agent.clone(), limiter));
        }
        let (_, limiter) = kept.as_mut().ok_or(BridgeError("escalation_rate_limit"))?;
        limiter.try_acquire(now as i64).map_err(|e| BridgeError(e.code()))
    }

    /// What the manager's hot queue holds about the case besides the event, in one short read
    /// only (as the reader's other reads): line 1's record (`manager_front_answers`), the
    /// playbook's outcome and checks (`manager_playbook_outcomes`) and whether the case brought
    /// a part new on its machine (`manager_case_novelty`). A table that is not there, or a queue
    /// that is busy or cannot be read, gives nothing of it.
    fn line3_facts(&self, case_id: &str) -> Line3Facts {
        use spud_store::rusqlite::OptionalExtension;
        if case_id.is_empty() || case_id.len() > 128 {
            return Line3Facts::default();
        }
        let queue = self.reader.state().join(super::QUEUE);
        let read = self.reader.read(&queue, |c| {
            let front = crate::front_store::case_front(c, case_id)?;
            let playbook = if super::has_table(c, "main", "manager_playbook_outcomes")? {
                c.query_row(
                    "SELECT playbook,outcome,checks,reason,proposed FROM manager_playbook_outcomes WHERE case_id=?1",
                    [case_id],
                    |r| Ok(Line3Playbook { playbook: r.get(0)?, outcome: r.get(1)?, checks: r.get(2)?, reason: r.get(3)?, proposed: r.get(4)? }),
                )
                .optional()?
            } else {
                None
            };
            let new_parts = if super::has_table(c, "main", "manager_case_novelty")? {
                c.query_row("SELECT new_parts FROM manager_case_novelty WHERE case_key=?1", [crate::baseline::digest64("case", case_id)], |r| r.get::<_, i64>(0))
                    .optional()?
            } else {
                None
            };
            // Wave 39D: the evidence document the lines were shown (line 2's, else line 1's
            // latest), and the case's naming record in the evidence store.
            let mut document: Option<String> = None;
            if super::has_table(c, "main", "manager_review_sent")? {
                document = c
                    .query_row("SELECT document FROM manager_review_sent WHERE case_id=?1", [case_id], |r| r.get::<_, Option<String>>(0))
                    .optional()?
                    .flatten()
                    .filter(|d| d.len() > 2);
            }
            if document.is_none() && super::has_table(c, "main", "manager_front_sent")? {
                document = c
                    .query_row("SELECT document FROM manager_front_sent WHERE case_id=?1 ORDER BY seq DESC LIMIT 1", [case_id], |r| r.get::<_, String>(0))
                    .optional()?
                    .filter(|d| d.len() > 2);
            }
            let named = if super::has_table(c, "main", "manager_case_facts")? && super::has_column(c, "manager_case_facts", "record")? {
                c.query_row("SELECT record FROM manager_case_facts WHERE case_id=?1", [case_id], |r| r.get::<_, Option<i64>>(0)).optional()?.flatten()
            } else {
                None
            };
            Ok(Line3Facts { front, playbook, new_parts, document: document.filter(|d| d.len() <= LINE3_DOCUMENT_BYTES), named, record: None })
        });
        let mut facts = read.unwrap_or_default();
        // The naming record as the sensor sent it (the evidence store, read only).
        if let Some(named) = facts.named {
            let agents = self.reader.state().join(super::AGENTS);
            facts.record = self
                .reader
                .read_log(&agents, |c| {
                    if !super::has_table(c, "main", "agent_records")? {
                        return Ok(None);
                    }
                    Ok(c.query_row("SELECT record FROM agent_records WHERE id=?1", [named], |r| r.get::<_, Vec<u8>>(0)).optional()?)
                })
                .ok()
                .flatten()
                .and_then(|bytes| crate::agent_feed::decode_record(&bytes).ok())
                .map(|stored| super::json_of(&stored.body));
        }
        facts
    }
}

impl spud_console::bridges::Line3AutoDecideUiBridge for UiLine3AutoDecide {
    fn enabled(&self) -> bool {
        true
    }

    // No name on the button: line 3's target may change between the page and the press, and the
    // ruling records the name of the one that answered.

    fn decide_case(&self, case_id: &str, now: f64) -> std::result::Result<spud_console::bridges::Line3AutoDecision, spud_console::bridges::BridgeError> {
        use spud_console::bridges::BridgeError;
        use spud_console::live::{LiveReading, LiveSource};
        use spud_console::owner_requests::Line3Target;
        if !self.reader.site_matches_manager() {
            return Err(BridgeError("line3_site_not_verified"));
        }
        match self.reader.health() {
            LiveReading::Available(health) if models_paused(&health) => return Err(BridgeError(crate::console_changes::model_control::PAUSED)),
            LiveReading::Available(_) => {}
            LiveReading::Busy => return Err(BridgeError("manager_busy")),
            LiveReading::Unavailable(code) => return Err(BridgeError(code)),
        }
        match line3_in_force(&self.reader) {
            None => Err(BridgeError("line3_target_unknown")),
            Some(Line3Target::SecondModel) => match self.reader.case_action_round(case_id) {
                LiveReading::Available(round) => Ok(decision_of_round(round.as_ref(), now)),
                LiveReading::Busy => Err(BridgeError("manager_busy")),
                LiveReading::Unavailable(code) => Err(BridgeError(code)),
            },
            Some(Line3Target::External(agent)) => self.ask_agent(&agent, case_id, now),
        }
    }
}

/// The owner paused the models from the console, as the manager's health record says.
fn models_paused(health: &serde_json::Value) -> bool {
    health.pointer("/console_changes/in_force/models_paused") == Some(&serde_json::Value::Bool(true))
}

/// A reading a line may give that names what the case is.
fn line2_reading(code: &str) -> bool {
    matches!(code, "expected_activity" | "needs_review" | "suspicious")
}

/// A reading as the console's rulings name it; anything else, `insufficient_evidence` among them,
/// is one it cannot tell.
fn disposition_of(code: Option<&str>) -> spud_console::bridges::Line3Disposition {
    use spud_console::bridges::Line3Disposition;
    match code {
        Some("expected_activity") => Line3Disposition::Routine,
        Some("needs_review") => Line3Disposition::WorthALook,
        Some("suspicious") => Line3Disposition::Suspicious,
        _ => Line3Disposition::CannotTell,
    }
}

/// `low`, `medium` or `high`, else `unstated`.
fn confidence_code(code: Option<&str>) -> &'static str {
    match code {
        Some("low") => "low",
        Some("medium") => "medium",
        Some("high") => "high",
        _ => "unstated",
    }
}

/// Untrusted words, with what looks like a secret masked, printable and bounded.
fn line3_words(text: Option<&str>) -> String {
    text.map_or_else(String::new, |t| spud_ai::evidence_v2::clean::clean(t, spud_console::bridges::LINE3_SUMMARY_CHARS).text)
}

fn cannot_tell(model: &str, now: f64) -> spud_console::bridges::Line3AutoDecision {
    spud_console::bridges::Line3AutoDecision {
        disposition: spud_console::bridges::Line3Disposition::CannotTell,
        confidence: "unstated".to_owned(),
        model: model.to_owned(),
        summary: String::new(),
        decided_at: now,
    }
}

/// Line 3's newest round about a case as a decision: only an accepted verdict reads as one; a
/// round not asked, timed out or refused, or no round at all, cannot tell.
fn decision_of_round(round: Option<&spud_console::action_round::ActionRound>, now: f64) -> spud_console::bridges::Line3AutoDecision {
    let model = round.and_then(|r| r.model.as_deref()).filter(|m| !m.trim().is_empty()).unwrap_or("line3-model");
    let Some(round) = round.filter(|r| r.outcome == "verdict") else { return cannot_tell(model, now) };
    spud_console::bridges::Line3AutoDecision {
        disposition: disposition_of(round.disposition.as_deref()),
        confidence: confidence_code(round.confidence.as_deref()).to_owned(),
        model: model.to_owned(),
        summary: line3_words(round.summary.as_deref()),
        decided_at: now,
    }
}

/// The readings an agent's advice may be labelled with, as `<reading>:` (lower case).
const LINE3_READING_LABELS: [(&str, spud_console::bridges::Line3Disposition); 5] = [
    ("routine:", spud_console::bridges::Line3Disposition::Routine),
    ("needs a look:", spud_console::bridges::Line3Disposition::WorthALook),
    ("worth a look:", spud_console::bridges::Line3Disposition::WorthALook),
    ("suspicious:", spud_console::bridges::Line3Disposition::Suspicious),
    ("cannot tell:", spud_console::bridges::Line3Disposition::CannotTell),
];

/// Words of advice that has not made up its mind (lower case).
const LINE3_UNSURE_WORDS: [&str; 4] = ["cannot tell", "cannot decide", "uncertain", "inconclusive"];

/// Words of advice that says it disagrees (lower case): a contradiction unless the advice also
/// says it disagrees with line 2 (`agrees_with_line2: false`).
const LINE3_DISAGREE_WORDS: [&str; 2] = ["i disagree", "disagree with"];

/// What an agent's advice reads as ([`spud_ai::escalation::ExternalAgentReply::advisory_summary`]),
/// pure, the same each time, and failing closed (Astra R1 of Wave 33, P2 #3; Astra R2, P2 #4):
/// anything that contradicts itself or is not clear reads as "cannot tell", which records nothing.
///
/// 1. Only advice that starts (after any leading ASCII white space, in any case) with a reading's
///    label, `Routine:`, `Needs a look:` or `Worth a look:`, `Suspicious:`, reads as that reading
///    `d`, and only unless it contradicts itself or is unsure:
///    - it says it agrees with line 2 (`agrees_with_line2: true`) and line 2 read the case
///      otherwise, or it says it disagrees and line 2 read it as `d`;
///    - another label of a different reading (`Cannot tell:` too) follows in its words;
///    - its words say they are unsure (`cannot tell`, `cannot decide`, `uncertain`,
///      `inconclusive`);
///    - its words say they disagree (`i disagree`, `disagree with`) and it does not say it
///      disagrees with line 2 (`agrees_with_line2` not `false`).
/// 2. `Cannot tell:` cannot tell.
/// 3. Advice without a label cannot tell, whatever it says of line 2: line 2's reading is never
///    taken from prose ("I disagree with Line 2." with `agrees_with_line2: true` is not line 2's
///    reading).
///
/// Advice either way: what it reads as is recorded as a label (`counted = 0`), never acted on.
pub(crate) fn parse_external_disposition(
    reply: &spud_ai::escalation::ExternalAgentReply,
    line2_disposition: Option<spud_console::bridges::Line3Disposition>,
) -> spud_console::bridges::Line3Disposition {
    use spud_console::bridges::Line3Disposition;
    let said = reply.advisory_summary.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let lower = said.to_ascii_lowercase();
    // No label, no reading: never line 2's reading taken from prose (Astra R2 of Wave 33, P2 #4).
    let Some((label, d)) = LINE3_READING_LABELS.iter().find(|(label, _)| lower.starts_with(label)).map(|(l, d)| (*l, *d)) else {
        return Line3Disposition::CannotTell;
    };
    if d == Line3Disposition::CannotTell {
        return Line3Disposition::CannotTell;
    }
    let contradicts_line2 = match (reply.agrees_with_line2, line2_disposition) {
        (Some(true), Some(l2)) => d != l2,
        (Some(false), Some(l2)) => d == l2,
        _ => false,
    };
    let rest = lower.get(label.len()..).unwrap_or_default();
    let another_label = LINE3_READING_LABELS.iter().any(|(other, o)| *o != d && rest.contains(other));
    let unsure = LINE3_UNSURE_WORDS.iter().any(|w| lower.contains(w));
    let disagrees = reply.agrees_with_line2 != Some(false) && LINE3_DISAGREE_WORDS.iter().any(|w| lower.contains(w));
    if contradicts_line2 || another_label || unsure || disagrees { Line3Disposition::CannotTell } else { d }
}

/// An agent's advice as a decision ([`parse_external_disposition`]), with `line2` line 2's reading
/// as a code when it has one.
fn decision_of_reply(reply: &spud_ai::escalation::ExternalAgentReply, line2: Option<&str>, label: &str, now: f64) -> spud_console::bridges::Line3AutoDecision {
    use spud_ai::escalation::AdvisoryConfidence;
    let disposition = parse_external_disposition(reply, line2.map(|code| disposition_of(Some(code))));
    let confidence = match reply.confidence {
        AdvisoryConfidence::Low => "low",
        AdvisoryConfidence::Medium => "medium",
        AdvisoryConfidence::High => "high",
    };
    spud_console::bridges::Line3AutoDecision {
        disposition,
        confidence: confidence.to_owned(),
        model: label.to_owned(),
        summary: line3_words(Some(&reply.advisory_summary)),
        decided_at: now,
    }
}

/// Line 2's reading of a case, as the packet names it: codes only, each from a fixed list.
struct Line2Reading {
    /// `expected_activity`, `needs_review` or `suspicious`.
    disposition: String,
    /// [`confidence_code`].
    confidence: &'static str,
    /// The evidence line 2 judged (lower-case SHA-256).
    digest: String,
}

/// Line 1's part of the packet when the case's own words cannot be sent: fixed words.
const LINE3_FIXED_LINE1: &str = "Not sent from the console: the case is named by its id and its evidence by its digest.";

/// Line 2's part of the packet when line 2 has not read the case.
const LINE3_NO_LINE2: &str = "Line 2 has not read this case yet; judge from the alert details, playbook checks, and Line 1 reading above.";

/// Why the agent is asked, and the one form of answer the console reads as a ruling
/// ([`parse_external_disposition`]).
const LINE3_REASON: &str =
    "The owner asked from the console for an advisory reading. Start the advice with Routine:, Needs a look:, Suspicious: or Cannot tell:. Nothing will be acted on.";

/// Longest code of one field in [`line3_case_context`], in characters.
const LINE3_CODE_CHARS: usize = 48;

/// The source formats the manager takes in (`spud_ingest`'s formats, the flow collector's and the
/// two the native collectors write): the only ones named to an agent.
const LINE3_SOURCE_FORMATS: [&str; 7] =
    ["suricata-eve", "ecs-alert", "unifi-manual-v1", "wazuh-alert", "unifi-cef-v1", "truenas-audit-v1", "spud-flow-alert-v1"];

/// Transport protocols named to an agent (lower case).
const LINE3_TRANSPORTS: [&str; 9] = ["tcp", "udp", "icmp", "icmpv6", "ipv6-icmp", "sctp", "gre", "esp", "igmp"];

/// What a sensor did, as named to an agent (lower case).
const LINE3_ACTIONS: [&str; 12] =
    ["allowed", "blocked", "alert", "drop", "dropped", "pass", "reject", "rejected", "deny", "denied", "accept", "accepted"];

/// The detector categories named to an agent: Suricata's classification (as the rule's words, or
/// as its short name), each sent as its short name. Any other category is not sent.
const LINE3_CATEGORIES: [(&str, &str); 43] = [
    ("not suspicious traffic", "not-suspicious"),
    ("unknown traffic", "unknown"),
    ("potentially bad traffic", "bad-unknown"),
    ("attempted information leak", "attempted-recon"),
    ("information leak", "successful-recon-limited"),
    ("large scale information leak", "successful-recon-largescale"),
    ("attempted denial of service", "attempted-dos"),
    ("denial of service", "successful-dos"),
    ("attempted user privilege gain", "attempted-user"),
    ("unsuccessful user privilege gain", "unsuccessful-user"),
    ("successful user privilege gain", "successful-user"),
    ("attempted administrator privilege gain", "attempted-admin"),
    ("successful administrator privilege gain", "successful-admin"),
    ("decode of an rpc query", "rpc-portmap-decode"),
    ("executable code was detected", "shellcode-detect"),
    ("a suspicious string was detected", "string-detect"),
    ("a suspicious filename was detected", "suspicious-filename-detect"),
    ("an attempted login using a suspicious username was detected", "suspicious-login"),
    ("a system call was detected", "system-call-detect"),
    ("a tcp connection was detected", "tcp-connection"),
    ("a network trojan was detected", "trojan-activity"),
    ("a client was using an unusual port", "unusual-client-port-connection"),
    ("detection of a network scan", "network-scan"),
    ("detection of a denial of service attack", "denial-of-service"),
    ("detection of a non-standard protocol or event", "non-standard-protocol"),
    ("generic protocol command decode", "protocol-command-decode"),
    ("access to a potentially vulnerable web application", "web-application-activity"),
    ("web application attack", "web-application-attack"),
    ("misc activity", "misc-activity"),
    ("misc attack", "misc-attack"),
    ("generic icmp event", "icmp-event"),
    ("inappropriate content was detected", "inappropriate-content"),
    ("potential corporate privacy violation", "policy-violation"),
    ("attempt to login by a default username and password", "default-login-attempt"),
    ("targeted malicious activity was detected", "targeted-activity"),
    ("exploit kit activity detected", "exploit-kit"),
    ("device retrieving external ip address detected", "external-ip-check"),
    ("domain observed used for c2 detected", "domain-c2"),
    ("possibly unwanted program detected", "pup-activity"),
    ("successful credential theft detected", "credential-theft"),
    ("possible social engineering attempted", "social-engineering"),
    ("crypto currency mining activity detected", "coin-mining"),
    ("malware command and control activity detected", "command-and-control"),
];

/// A code that may go to an agent: ASCII `[a-z0-9_.:-]`, 1 to [`LINE3_CODE_CHARS`] characters,
/// and no address (IPv4, or IPv6 such as `2001:db8::1`): no slash, no `@`, no space, no prose.
fn line3_code_ok(code: &str) -> bool {
    (1..=LINE3_CODE_CHARS).contains(&code.len())
        && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-'))
        && code.parse::<std::net::IpAddr>().is_err()
        && !code.contains("::")
        // Groups of hex digits joined by dots or colons are shaped as an address, whole or cut.
        && !(code.contains(['.', ':']) && code.split(['.', ':']).all(|p| p.bytes().all(|b| b.is_ascii_hexdigit())))
}

/// A whole number of at most `digits` digits, without a sign or a leading zero (but `0`).
fn line3_number(text: &str, digits: usize, max: u64) -> Option<String> {
    let t = text.trim();
    let ok = (1..=digits).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()) && (t == "0" || !t.starts_with('0'));
    ok.then(|| t.parse::<u64>().ok()).flatten().filter(|n| *n <= max).map(|n| n.to_string())
}

/// A code of the manager's own (a reason or an outcome): `[a-z][a-z0-9_]*`, at most
/// [`LINE3_CODE_CHARS`] characters: no dot, colon, hyphen or other mark a name or an address needs.
fn line3_reason_code(text: &str) -> Option<&str> {
    let t = text.trim();
    let ok = (1..=LINE3_CODE_CHARS).contains(&t.len())
        && t.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    ok.then_some(t)
}

/// What kind of alert a case is, as codes and numbers the manager controls (Astra R1 of Wave 33,
/// P1 #2): where it came from (the input), the source format, the signature's number, every one
/// of its categories (each as the classification's short name, or as a code of its own such as a
/// native sensor's `login_failure`), the transport, the destination port, the sensor's action,
/// the detector's severity, and the case's outcome and reason codes. Each passes a fixed list or a
/// strict code check ([`line3_code_ok`]); anything else is left out of this part. It opens line
/// 1's part of the packet ([`line3_line1`]), and is all of it when the rest cannot be sent.
fn line3_case_context(case: &spud_console::live::LiveCase) -> String {
    let field = |label: &str| case.fields.iter().find(|(l, v)| *l == label && !v.trim().is_empty()).map(|(_, v)| v.trim());
    let lower = |text: &str| text.trim().to_ascii_lowercase();
    let mut parts: Vec<(&str, String)> = Vec::new();
    if spud_console::live::INPUTS.contains(&case.input) {
        parts.push(("source", case.input.to_owned()));
    }
    if let Some(f) = field("Source format").map(lower).filter(|f| LINE3_SOURCE_FORMATS.contains(&f.as_str())) {
        parts.push(("source_format", f));
    }
    if let Some(n) = field("Signature id").and_then(|v| line3_number(v, 10, u64::from(u32::MAX))) {
        parts.push(("signature_id", n));
    }
    // Every category the detector gave: a native sensor's are joined (`login_failure,login`).
    let categories: Vec<String> = field("Category").map(line3_category_codes).unwrap_or_default();
    if !categories.is_empty() {
        parts.push(("category", categories.join(",")));
    }
    if let Some(t) = field("Transport").map(lower).filter(|t| LINE3_TRANSPORTS.contains(&t.as_str())) {
        parts.push(("transport", t));
    }
    if let Some(p) = field("Destination port").and_then(|v| line3_number(v, 5, 65_535)) {
        parts.push(("dest_port", p));
    }
    if let Some(a) = field("Action").map(lower).filter(|a| LINE3_ACTIONS.contains(&a.as_str())) {
        parts.push(("action", a));
    }
    if let Some(s) = case.severity.as_deref().and_then(spud_proto::types::Severity::parse) {
        parts.push(("severity", s.as_str().to_owned()));
    }
    if let Some(s) = case.result_status.as_deref().and_then(line3_reason_code) {
        parts.push(("outcome", s.to_owned()));
    }
    if let Some(r) = case.result_reason.as_deref().and_then(line3_reason_code) {
        parts.push(("reason", r.to_owned()));
    }
    let codes: Vec<String> = parts
        .into_iter()
        .filter(|(k, v)| if *k == "category" { v.split(',').all(line3_code_ok) } else { line3_code_ok(v) })
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let text = format!("Alert codes: {}.", if codes.is_empty() { "none".to_owned() } else { codes.join("; ") });
    text.chars().take(spud_ai::escalation::MAX_SUMMARY_CHARS).collect()
}

/// Every category a case's detector gave, each as the classification's short name (from its words
/// or its short name) or as a code of its own: a native sensor's are joined by commas or
/// semicolons (`login_failure,login`, `defense_exec,audit`), and none of them is left out for
/// that. A part that is no code is not among them ([`line3_line1`] sends its words, scrubbed).
fn line3_category_codes(text: &str) -> Vec<String> {
    text.split([',', ';'])
        .filter_map(|part| {
            let lower = part.trim().to_ascii_lowercase();
            if let Some((_, code)) = LINE3_CATEGORIES.iter().find(|(words, code)| lower == *words || lower == *code) {
                return Some((*code).to_owned());
            }
            line3_code_ok(&lower).then_some(lower)
        })
        .take(LINE3_MOST_CATEGORIES)
        .collect()
}

/// Most categories of one case named as codes.
const LINE3_MOST_CATEGORIES: usize = 8;

/// Whether every part of a category is a code ([`line3_category_codes`]).
fn line3_category_all_codes(text: &str) -> bool {
    text.split([',', ';']).filter(|p| !p.trim().is_empty()).all(|p| !line3_category_codes(p).is_empty())
}

// ------------------------------------------------------------------ Wave 38A: line 3's words

/// Every mark a scrubbed text may hold. Since Wave 39D only secrets are marked: the defender lines
/// (Line 3, the owner's chosen external advisor, included) see addresses, hardware addresses,
/// host and account names and full paths as they are; only an export is scrubbed of them
/// (`spud_cases::community_share`).
const LINE3_MARKS: [&str; 2] = [spud_ai::evidence_v2::mask::MASK, spud_ai::escalation::REDACTED_SECRET];

/// Most of one text [`scrub_line3_text`] looks at, in characters. The rest is left out, and with
/// it the last word looked at, which may be part of a secret. Far below what the masking looks at,
/// even after every mark has made the text longer.
const LINE3_SCRUB_LOOK_AT: usize = 2048;
/// Longest value of one detail sent, in characters.
const LINE3_VALUE_CHARS: usize = 240;
/// Longest command line, message or summary of the event sent, in characters.
const LINE3_LONG_VALUE_CHARS: usize = 480;
/// Longest summary of line 2's (or of the case's result) sent, in characters.
const LINE3_SUMMARY_PART_CHARS: usize = 1200;
/// Longest one of line 2's doubts sent, in characters.
const LINE3_DOUBT_CHARS: usize = 300;
/// The parts of a packet's text are joined by this (the packet takes one line only).
const LINE3_PART_SEP: &str = " | ";
/// A part is not begun with less room than this left.
const LINE3_LEAST_PART_ROOM: usize = 24;

/// Words that name how an `Authorization` header's credential is given (lower case).
const LINE3_AUTH_SCHEMES: [&str; 7] = ["bearer", "basic", "token", "digest", "negotiate", "ntlm", "apikey"];
/// Public keys' type words (lower case): the packet's check refuses them, so the key goes with
/// its type.
const LINE3_PUBLIC_KEY_TYPES: [&str; 6] = ["ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-", "sk-ssh-ed25519", "sk-ecdsa-sha2-"];
/// Prefixes of well-known keys and tokens (as written); at least 16 more characters follow one,
/// with a digit or a capital among them.
const LINE3_TOKEN_PREFIXES: [&str; 24] = [
    "sk-", "sk_live_", "sk_test_", "pk_live_", "pk_test_", "rk_live_", "rk_test_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
    "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-", "AIza", "npm_", "hf_", "shpat_",
];
/// Key words of a secret's name (lower case): `password`, `db_password`, `X-Api-Key`,
/// `client_secret`, `refresh_token`.
const LINE3_SECRET_KEY_WORDS: [&str; 14] = [
    "password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "api-key", "private_key", "private-key",
    "privatekey", "access_key", "access-key", "credential",
];
/// Short names of a secret, alone or after `_`, `-` or `.` (`pass`, `db_pass`, `pwd`, `x-auth`).
const LINE3_SECRET_KEY_ENDS: [&str; 3] = ["pass", "pwd", "auth"];

/// Line 3's text scrubber (Wave 38A; secrets only since Wave 39D). Untrusted words of a case (a
/// rule's title, a command line, a log message, a model's summary) are made fit to send to the
/// owner's external advisor: everything that helps to judge the case stays (rule names and
/// numbers, categories, services, units, programs, packages, full paths, outcomes, the lines'
/// readings, and, by the owner's direction of Wave 39D, every IPv4 and IPv6 address, hardware
/// address, host name, account and mail address), and every key, password, token and secret is
/// replaced by `[redacted-secret]`:
///
/// 1. a private key's block (`-----BEGIN ... -----END ...-----`, or to the end) and a public key
///    with its type word (`ssh-ed25519 AAAA...`);
/// 2. `Bearer <token>` anywhere, `Basic <base64>`, the value of an `Authorization:` header (its
///    scheme word too), the rest of a `Cookie:` header, and the word after a flag that names a
///    secret (`--db-password <value>`);
/// 3. the user and password of a URL (`scheme://user:pass@host` keeps `@host`);
/// 4. the value of `key=value`, `key: value` and `"key": "value"` whose key names a secret
///    (`password`, `passwd`, `pass`, `pwd`, `secret`, `token`, `api_key`, `apikey`,
///    `private_key`, `access_key`, `auth`, and longer names holding one of them);
/// 5. known key prefixes (`sk-`, `ghp_`, `gho_`, `github_pat_`, `AKIA`, `xoxb-`, ...), JSON web
///    tokens (`eyJ...`) and long opaque runs: 32 or more hex digits, or 32 or more letters and
///    digits of mixed case (SpudGuard's own rule ids and signature names are far shorter);
/// 6. last, the packet's own masking ([`spud_ai::evidence_v2::mask::mask`]), until it finds
///    nothing more: what it would refuse is masked here too.
///
/// Control characters become spaces, characters that do not show are dropped, and runs of white
/// space become one space. Pure: the same text gives the same words. Over-masking is the safe
/// failure; the packet's own check still runs over what is sent.
pub(crate) fn scrub_line3_text(text: &str) -> String {
    let mut looked: String = text.chars().take(LINE3_SCRUB_LOOK_AT).collect();
    if looked.len() < text.len() {
        let keep = looked.rfind(char::is_whitespace).unwrap_or(0);
        looked.truncate(keep);
    }
    // A mark already there (a text scrubbed before) reads as one to every step below.
    let t = line3_shown(&looked).replace(spud_ai::escalation::REDACTED_SECRET, spud_ai::evidence_v2::mask::MASK);
    let t = line3_scrub_pem(&t);
    let t = line3_scrub_words(&t);
    let t = line3_scrub_url_credentials(&t);
    let t = line3_scrub_pairs(&t);
    let t = line3_runs(&t, |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'), true, line3_token_span);
    line3_backstop(&t)
}

/// The packet's own masking, until it finds nothing more, with its mark written as
/// [`spud_ai::escalation::REDACTED_SECRET`] (and one mark for several side by side).
fn line3_backstop(text: &str) -> String {
    let mut t = text.replace(spud_ai::escalation::REDACTED_SECRET, spud_ai::evidence_v2::mask::MASK);
    for _ in 0..4 {
        let (masked, found) = spud_ai::evidence_v2::mask::mask(&t);
        t = masked;
        if found == 0 {
            break;
        }
    }
    let secret = spud_ai::escalation::REDACTED_SECRET;
    let mut out = t.replace(spud_ai::evidence_v2::mask::MASK, secret);
    let twice = format!("{secret} {secret}");
    while out.contains(&twice) {
        out = out.replace(&twice, secret);
    }
    out
}

/// Characters that do not show, or change the direction of what follows.
fn line3_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// One line of shown characters: control characters as spaces, invisible ones dropped, white
/// space as single spaces.
fn line3_shown(text: &str) -> String {
    let shown: String = text.chars().filter(|c| !line3_invisible(*c)).map(|c| if c.is_control() { ' ' } else { c }).collect();
    shown.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A private key's block, from `-----BEGIN` to the end of `-----END ...-----` (or of the text).
fn line3_scrub_pem(text: &str) -> String {
    const BEGIN: &str = "-----begin";
    const END: &str = "-----end";
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(found) = lower.get(at..).and_then(|rest| rest.find(BEGIN)) {
        let start = at + found;
        out.push_str(text.get(at..start).unwrap_or_default());
        out.push_str(spud_ai::evidence_v2::mask::MASK);
        let end = lower
            .get(start + BEGIN.len()..)
            .and_then(|rest| rest.find(END))
            .map(|e| start + BEGIN.len() + e + END.len())
            .and_then(|e| lower.get(e..).and_then(|rest| rest.find("-----")).map(|f| e + f + "-----".len()));
        at = end.unwrap_or(text.len());
    }
    out.push_str(text.get(at..).unwrap_or_default());
    out
}

/// A word split into its leading punctuation, its middle and its trailing punctuation.
fn line3_edges(word: &str) -> (&str, &str, &str) {
    let edge = |c: char| matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '{' | '}');
    let start = word.len() - word.trim_start_matches(edge).len();
    let middle = word.get(start..).unwrap_or_default();
    let end = middle.trim_end_matches(edge).len();
    (word.get(..start).unwrap_or_default(), middle.get(..end).unwrap_or_default(), middle.get(end..).unwrap_or_default())
}

/// At least 8 characters of base64's, not all lower case.
fn line3_base64_shaped(s: &str) -> bool {
    s.len() >= 8
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_'))
        && !s.bytes().all(|c| c.is_ascii_lowercase())
}

/// Credentials by the words around them ([`scrub_line3_text`], 1 and 2). `text` is one line of
/// single spaces ([`line3_shown`]).
fn line3_scrub_words(text: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Next {
        Nothing,
        Word,
        SchemeOrWord,
        Base64,
        KeyBody,
        Rest,
    }
    let mask = spud_ai::evidence_v2::mask::MASK;
    let mut out = String::with_capacity(text.len());
    let mut next = Next::Nothing;
    for piece in text.split_inclusive(' ') {
        let word = piece.strip_suffix(' ').unwrap_or(piece);
        let space = piece.get(word.len()..).unwrap_or_default();
        let (lead, core, tail) = line3_edges(word);
        let lower = core.to_ascii_lowercase();
        let now = std::mem::replace(&mut next, Next::Nothing);
        if now == Next::Rest {
            next = Next::Rest;
        }
        if core.is_empty() || word.contains(mask) {
            out.push_str(piece);
            continue;
        }
        let hide = match now {
            Next::Nothing => false,
            Next::Word | Next::Rest => true,
            Next::SchemeOrWord => {
                if LINE3_AUTH_SCHEMES.contains(&lower.as_str()) {
                    next = Next::Word;
                }
                true
            }
            Next::Base64 => line3_base64_shaped(core),
            Next::KeyBody => core.len() >= 16 && line3_base64_shaped(core),
        };
        let header = lower.strip_suffix(':').or_else(|| lower.strip_suffix('='));
        let masked = if hide {
            true
        } else if lower.contains("bearer") {
            next = Next::Word;
            true
        } else if lower == "basic" {
            next = Next::Base64;
            false
        } else if LINE3_PUBLIC_KEY_TYPES.iter().any(|k| lower.starts_with(k)) {
            next = Next::KeyBody;
            true
        } else if lower.ends_with("cookie:") || lower.ends_with("cookie=") {
            next = Next::Rest;
            true
        } else if header.is_some_and(|name| name.ends_with("authorization")) {
            next = Next::SchemeOrWord;
            false
        } else if core.starts_with('-') && !core.contains(['=', ':']) && line3_secret_key(core) {
            // A flag whose value is the next word (`--db-password <value>`).
            next = Next::Word;
            false
        } else {
            // A header and its value glued together (`Authorization:xyz`).
            lower.contains("authorization:") || lower.contains("authorization=")
        };
        if masked {
            out.push_str(lead);
            out.push_str(mask);
            out.push_str(tail);
        } else {
            out.push_str(word);
        }
        out.push_str(space);
    }
    out
}

/// The user and password of each URL (`scheme://user:pass@host`): its host stays.
fn line3_scrub_url_credentials(text: &str) -> String {
    let mask = spud_ai::evidence_v2::mask::MASK;
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (head, after) = rest.split_at(at + "://".len());
        out.push_str(head);
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')' | '|'))
            .unwrap_or(after.len());
        let authority = after.get(..end).unwrap_or_default();
        match authority.rfind('@') {
            Some(user_end) if user_end > 0 && !authority.starts_with(mask) => {
                out.push_str(mask);
                rest = after.get(user_end..).unwrap_or_default();
            }
            _ => rest = after,
        }
    }
    out.push_str(rest);
    out
}

/// Whether a key names a secret ([`LINE3_SECRET_KEY_WORDS`], [`LINE3_SECRET_KEY_ENDS`]).
fn line3_secret_key(key: &str) -> bool {
    let lower = key.trim_start_matches('-').to_ascii_lowercase();
    LINE3_SECRET_KEY_WORDS.iter().any(|w| lower.contains(w))
        || lower.rsplit(['_', '-', '.']).next().is_some_and(|last| LINE3_SECRET_KEY_ENDS.contains(&last))
}

/// The value of each `key=value`, `key: value` and `"key": "value"` whose key names a secret
/// ([`line3_secret_key`]), quoted or bare.
fn line3_scrub_pairs(text: &str) -> String {
    let mask = spud_ai::evidence_v2::mask::MASK;
    let b = text.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let key_byte = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.');
    let value_end = |c: u8| {
        c == 0 || c.is_ascii_whitespace() || matches!(c, b'&' | b';' | b',' | b'"' | b'\'' | b')' | b']' | b'}' | b'<' | b'>' | b'|')
    };
    let mut out = String::with_capacity(text.len());
    let (mut i, mut copied) = (0_usize, 0_usize);
    while i < b.len() {
        if !key_byte(at(i)) || (i > 0 && key_byte(at(i - 1))) {
            i += 1;
            continue;
        }
        let start = i;
        while key_byte(at(i)) {
            i += 1;
        }
        if !line3_secret_key(text.get(start..i).unwrap_or_default()) {
            continue;
        }
        let mut k = i;
        if matches!(at(k), b'"' | b'\'') {
            k += 1;
        }
        while at(k) == b' ' {
            k += 1;
        }
        // `key://` is a URL's scheme, not a key and its value.
        if !matches!(at(k), b'=' | b':') || (at(k) == b':' && at(k + 1) == b'/') {
            continue;
        }
        k += 1;
        while at(k) == b' ' {
            k += 1;
        }
        let (value_start, value_stop) = match at(k) {
            q @ (b'"' | b'\'') => (k + 1, (k + 1..b.len()).find(|j| at(*j) == q).unwrap_or(b.len())),
            _ => (k, (k..b.len()).find(|j| value_end(at(*j))).unwrap_or(b.len())),
        };
        // A whole mark is a value masked already; a mark with more glued to it is not.
        let after = text.get(value_start..).unwrap_or_default();
        let marked = LINE3_MARKS.iter().any(|m| after.starts_with(m) && value_end(at(value_start + m.len())));
        if marked {
            i = value_stop.max(i);
            continue;
        }
        let value = text.get(value_start..value_stop).unwrap_or_default();
        if !value.is_empty() {
            out.push_str(text.get(copied..value_start).unwrap_or_default());
            out.push_str(mask);
            copied = value_stop;
        }
        i = value_stop.max(i);
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    out
}

/// Each maximal run of ASCII bytes `member` takes, replaced where `judge` says so: `judge` gives
/// the part of the run to replace (from, to) and its mark. With `strict`, only a run with no
/// letter or digit just before or after it is judged.
fn line3_runs(
    text: &str,
    member: impl Fn(u8) -> bool,
    strict: bool,
    judge: impl Fn(&str) -> Option<(usize, usize, &'static str)>,
) -> String {
    let b = text.as_bytes();
    let at = |i: usize| b.get(i).copied().unwrap_or(0);
    let mut out = String::with_capacity(text.len());
    let (mut i, mut copied) = (0_usize, 0_usize);
    while i < b.len() {
        if !member(at(i)) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && member(at(i)) {
            i += 1;
        }
        let before = start.checked_sub(1).map_or(0, at);
        if strict && (before.is_ascii_alphanumeric() || at(i).is_ascii_alphanumeric()) {
            continue;
        }
        if let Some((from, to, mark)) = judge(text.get(start..i).unwrap_or_default()) {
            out.push_str(text.get(copied..start + from).unwrap_or_default());
            out.push_str(mark);
            copied = start + to;
        }
    }
    out.push_str(text.get(copied..).unwrap_or_default());
    out
}

/// A run without the dots (or dashes) at its ends: where it starts, and the rest.
fn line3_trimmed<'a>(run: &'a str, edge: &[char]) -> (usize, &'a str) {
    let core = run.trim_matches(edge);
    (run.len() - run.trim_start_matches(edge).len(), core)
}

/// A key or token among letters, digits, `_`, `-` and `.` ([`scrub_line3_text`], 5).
fn line3_token_span(run: &str) -> Option<(usize, usize, &'static str)> {
    let (lead, core) = line3_trimmed(run, &['.', '-']);
    let tail_ok = |rest: &str, least: usize| rest.len() >= least && rest.bytes().any(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
    let aws = ["AKIA", "ASIA"].iter().any(|p| {
        core.strip_prefix(p).is_some_and(|rest| rest.len() >= 16 && rest.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
    });
    let opaque = |part: &str| {
        part.len() >= 32
            && (part.bytes().all(|c| c.is_ascii_hexdigit())
                || (part.bytes().any(|c| c.is_ascii_uppercase())
                    && part.bytes().any(|c| c.is_ascii_lowercase())
                    && part.bytes().any(|c| c.is_ascii_digit())))
    };
    let secret = aws
        || LINE3_TOKEN_PREFIXES.iter().any(|p| core.strip_prefix(p).is_some_and(|rest| tail_ok(rest, 16)))
        || (core.starts_with("eyJ") && core.len() >= 16)
        || core.split(['.', '-', '_']).any(opaque);
    secret.then_some((lead, lead + core.len(), spud_ai::evidence_v2::mask::MASK))
}

/// At most `max` characters of a scrubbed text, never ending in half a mark; `…` says it was cut.
fn line3_cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut kept: String = text.chars().take(max.saturating_sub(1)).collect();
    if let Some(open) = kept.rfind('[')
        && !kept.get(open..).unwrap_or_default().contains(']')
    {
        kept.truncate(open);
    }
    let mut kept = kept.trim_end().to_owned();
    kept.push('…');
    kept
}

/// One untrusted value as it may be sent: scrubbed ([`scrub_line3_text`]) and cut to `max`
/// characters. Fails closed: a value the packet's check would still take for a secret is sent as
/// the mark alone. `None` for nothing.
fn line3_value(text: &str, max: usize) -> Option<String> {
    let scrubbed = line3_cut(&scrub_line3_text(text), max);
    if scrubbed.is_empty() {
        return None;
    }
    Some(if spud_ai::escalation::text_holds_secret(&scrubbed) { spud_ai::escalation::REDACTED_SECRET.to_owned() } else { scrubbed })
}

/// Parts of a packet's text joined by [`LINE3_PART_SEP`] within
/// [`spud_ai::escalation::MAX_SUMMARY_CHARS`], in their order (the first are the most needed;
/// the last part to start is cut to fit). A part the packet's check would refuse is left out;
/// parts that pass alone but not together (a header's name at the end of one) are masked
/// together once more.
fn line3_join(parts: &[String]) -> String {
    let max = spud_ai::escalation::MAX_SUMMARY_CHARS;
    let mut out = String::new();
    for part in parts.iter().filter(|p| !p.is_empty() && !spud_ai::escalation::text_holds_secret(p)) {
        let sep = if out.is_empty() { 0 } else { LINE3_PART_SEP.len() };
        let room = max.saturating_sub(out.chars().count() + sep);
        if room < LINE3_LEAST_PART_ROOM {
            break;
        }
        if sep > 0 {
            out.push_str(LINE3_PART_SEP);
        }
        out.push_str(&line3_cut(part, room));
    }
    if spud_ai::escalation::text_holds_secret(&out) { line3_cut(&line3_backstop(&out), max) } else { out }
}

/// A scalar of an event as text; a list of scalars as its first few, joined.
fn line3_text_of(value: &spud_proto::Value) -> Option<String> {
    use spud_proto::Value;
    match value {
        Value::String(s) => Some(s.clone()).filter(|s| !s.trim().is_empty()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(items) => {
            let each: Vec<String> = items.iter().take(4).filter_map(|i| match i {
                Value::Array(_) | Value::Object(_) => None,
                other => line3_text_of(other),
            }).collect();
            (!each.is_empty()).then(|| each.join(", "))
        }
        Value::Null | Value::Object(_) => None,
    }
}

/// The event's details an agent is told, in this order, from the event's `source_metadata` (or
/// the event itself): what the detector and the sensor say happened.
const LINE3_EVENT_KEYS: [&str; 20] = [
    "rule_description", "event_type", "unit", "service", "process", "comm", "exe", "cmdline", "user_role", "package",
    "protocol", "dst_port", "file", "path", "fim_area", "fim_change", "program", "decoder", "message", "summary",
];
/// Details that may be longer ([`LINE3_LONG_VALUE_CHARS`]).
const LINE3_LONG_KEYS: [&str; 3] = ["cmdline", "message", "summary"];
/// Details read from `source_metadata` only: the event's own are in the alert's codes.
const LINE3_METADATA_ONLY_KEYS: [&str; 2] = ["dst_port", "protocol"];

/// The stored event's details, as `key=value`, each scrubbed and bounded ([`line3_value`]): the
/// detector's raw severity and the rule's revision, the details of [`LINE3_EVENT_KEYS`], what a
/// folded case is made of, and the first of the event's limitations. Never the raw event.
fn line3_event_details(event: &spud_proto::Value) -> Vec<String> {
    let meta = event.get("source_metadata").filter(|m| m.as_object().is_some());
    let mut out = Vec::new();
    let mut push = |key: &str, text: Option<String>, max: usize| {
        if let Some(value) = text.as_deref().and_then(|t| line3_value(t, max)) {
            out.push(format!("{key}={value}"));
        }
    };
    push("detector_severity_raw", event.get("detector_severity_raw").and_then(line3_text_of), 32);
    push("signature_revision", event.get("signature_revision").and_then(line3_text_of), 32);
    for key in LINE3_EVENT_KEYS {
        let own = if LINE3_METADATA_ONLY_KEYS.contains(&key) { None } else { event.get(key) };
        let Some(text) = meta.and_then(|m| m.get(key)).or(own).and_then(line3_text_of) else { continue };
        push(key, Some(text), if LINE3_LONG_KEYS.contains(&key) { LINE3_LONG_VALUE_CHARS } else { LINE3_VALUE_CHARS });
    }
    if let Some(fold) = meta.and_then(|m| m.get("folded")).filter(|f| f.as_object().is_some()) {
        for key in ["kind", "records", "text", "rules"] {
            push(&format!("folded_{key}"), fold.get(key).and_then(line3_text_of), LINE3_VALUE_CHARS);
        }
        if let Some(spud_proto::Value::Array(paths)) = fold.get("paths") {
            let names: Vec<String> = paths.iter().take(3).filter_map(spud_proto::Value::as_str).map(str::to_owned).collect();
            push("folded_paths", Some(names.join(", ")).filter(|n| !n.is_empty()), LINE3_VALUE_CHARS);
        }
    }
    // Wave 39D: the manager's naming of a flow alert's networks.
    if let Some(site) = event.get("flow_site") {
        for key in ["src_network", "dst_network"] {
            push(&format!("flow_{key}"), site.get(key).and_then(line3_text_of), LINE3_VALUE_CHARS);
        }
    }
    if let Some(spud_proto::Value::Array(notes)) = event.get("limitations") {
        for note in notes.iter().take(2) {
            push("limitation", line3_text_of(note), LINE3_VALUE_CHARS);
        }
    }
    out
}

/// Line 1's reading ([`crate::front_store::case_front`]) as codes: its model, its disposition and
/// confidence (`d_choice`, `d_confidence`), its reading of the rule (`r_choice`), of the context
/// (`c_choice`), its lean, its outcome and reason; or why it was not asked.
fn line3_front_part(front: &spud_console::front_line::FrontLineAnswer) -> Option<String> {
    let model = line3_value(&front.model, 64).unwrap_or_else(|| "line 1".to_owned());
    let code = |text: &str| Some(text.trim().to_ascii_lowercase()).filter(|t| line3_code_ok(t));
    if let Some(why) = front.not_asked.as_deref() {
        return Some(format!("Line 1 ({model}): not asked ({})", code(why).unwrap_or_else(|| "no reason given".into())));
    }
    let mut items = Vec::new();
    if let Some(d) = code(&front.disposition.choice) {
        items.push(format!("d_choice={d}"));
    }
    if let Some(p) = front.disposition.confidence.filter(|p| (0.0..=1.0).contains(p)) {
        items.push(format!("d_confidence={p:.2}"));
    }
    if let Some(r) = code(&front.rule_assessment.choice) {
        items.push(format!("r_choice={r}"));
    }
    if let Some(c) = front.context_anomaly.as_ref().and_then(|c| code(&c.choice)) {
        items.push(format!("c_choice={c}"));
    }
    for (key, value) in [("front_lean", front.front_lean.as_deref()), ("outcome", Some(front.outcome.as_str())), ("reason", Some(front.reason.as_str()))] {
        if let Some(v) = value.and_then(code) {
            items.push(format!("{key}={v}"));
        }
    }
    (!items.is_empty()).then(|| format!("Line 1 ({model}): {}", items.join("; ")))
}

/// The playbook's checks as `check=answer`, from the stored `check=answer:why;...`
/// ([`crate::playbook::answers_text`]). Only a check's code and an answer of `yes`, `no` or
/// `unknown` are sent; a check whose name reads as a secret's (`secret_path_touch`) is written
/// `secret_path_touch is yes`, so the masking does not take its answer for a secret.
fn line3_checks(text: &str) -> Vec<String> {
    text.split(';')
        .take(32)
        .filter_map(|part| {
            let (label, rest) = part.split_once('=')?;
            let (label, answer) = (label.trim(), rest.split(':').next()?.trim());
            let label_ok = (1..=64).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'/' | b'.' | b'-'));
            (label_ok && matches!(answer, "yes" | "no" | "unknown")).then(|| {
                if spud_ai::evidence_v2::mask::is_secret_key(label) { format!("{label} is {answer}") } else { format!("{label}={answer}") }
            })
        })
        .collect()
}

/// The playbook's outcome of the case: which playbook, what it would do, its checks and why.
fn line3_playbook_part(playbook: &Line3Playbook) -> String {
    let mut items = Vec::new();
    for (key, value, max) in [("playbook", Some(playbook.playbook.as_str()), 64), ("playbook_outcome", Some(playbook.outcome.as_str()), 64)] {
        if let Some(v) = value.and_then(|v| line3_value(v, max)) {
            items.push(format!("{key}={v}"));
        }
    }
    let checks = line3_checks(&playbook.checks);
    if !checks.is_empty() {
        items.push(format!("checks: {}", checks.join(", ")));
    }
    if let Some(r) = line3_value(&playbook.reason, LINE3_VALUE_CHARS) {
        items.push(format!("reason={r}"));
    }
    if let Some(p) = playbook.proposed.as_deref().and_then(|p| line3_value(p, 64)) {
        items.push(format!("proposed={p}"));
    }
    format!("Playbook: {}", items.join("; "))
}

/// Line 1's part of the packet (Wave 38A): the alert's codes ([`line3_case_context`]); the rule's
/// title and any category that is not a code, scrubbed; line 1's reading; the playbook's outcome
/// and checks; whether the case brought a part new on its machine; and the stored event's details
/// ([`line3_event_details`]). Every untrusted word is scrubbed ([`scrub_line3_text`]); the whole
/// is one line within [`spud_ai::escalation::MAX_SUMMARY_CHARS`] ([`line3_join`]).
fn line3_line1(case: &spud_console::live::LiveCase, event: Option<&spud_proto::Value>, facts: &Line3Facts) -> String {
    let field = |label: &str| case.fields.iter().find(|(l, v)| *l == label && !v.trim().is_empty()).map(|(_, v)| v.as_str());
    let mut parts = vec![line3_case_context(case)];
    // Wave 39D: the full network facts first (addresses, offline location, ports and services,
    // flow counts, socket and process, the peers around it), never masked.
    if let Some(network) = line3_network_part(case) {
        parts.push(network);
    }
    if let Some(signature) = field("Signature").and_then(|s| line3_value(s, LINE3_VALUE_CHARS)) {
        parts.push(format!("Signature: {signature}"));
    }
    if let Some(words) = field("Category").filter(|c| !line3_category_all_codes(c)).and_then(|c| line3_value(c, LINE3_VALUE_CHARS)) {
        parts.push(format!("Category: {words}"));
    }
    if let Some(front) = facts.front.as_ref().and_then(line3_front_part) {
        parts.push(front);
    }
    if let Some(playbook) = &facts.playbook {
        parts.push(line3_playbook_part(playbook));
    }
    if let Some(n) = facts.new_parts {
        let words = if n > 0 { " (the case brought a part new on its machine: a first appearance)" } else { " (nothing new on its machine)" };
        parts.push(format!("Novelty: new_parts={n}{words}"));
    }
    let details = event.map(line3_event_details).unwrap_or_default();
    if !details.is_empty() {
        parts.push(format!("Event details: {}", details.join("; ")));
    }
    if let Some(doc) = facts.document.as_deref().and_then(line3_document_part) {
        parts.push(doc);
    }
    if let Some(record) = facts.record.as_ref().and_then(line3_record_part) {
        parts.push(record);
    }
    line3_join(&parts)
}

/// Longest stored evidence document read for line 3, in bytes (the library's documents are at
/// most 12,000).
const LINE3_DOCUMENT_BYTES: usize = 64 * 1024;
/// Most characters of one flattened item (a document item, the naming record) sent.
const LINE3_ITEM_CHARS: usize = 600;
/// Most `path=value` pieces of one flattened item.
const LINE3_ITEM_PIECES: usize = 48;

/// The case's network fields sent to line 3 (Wave 39D), in this order: the shown fields of these
/// labels, each as `label=value`, scrubbed of secrets only.
const LINE3_NETWORK_LABELS: [&str; 21] = [
    "Source address",
    "Source port",
    "Source location",
    "Destination address",
    "Destination port",
    "Destination location",
    "Transport",
    "Port service",
    "Flow direction",
    "Flow protocol",
    "Packets",
    "Bytes",
    "TCP flags",
    "Input interface",
    "Output interface",
    "Socket",
    "Process",
    "SOCKADDR target",
    "Network records",
    "Network endpoints",
    "Network peer",
];

/// Line 3's network part (Wave 39D): the case's addresses in full with their offline location
/// (scope, RIR region, country, city, AS), its ports with their usual service and risk, the flow
/// record's counts, the socket and its owning process, the socket address a call connected to,
/// and the network sensor's peers around the case. Only secrets are scrubbed.
fn line3_network_part(case: &spud_console::live::LiveCase) -> Option<String> {
    let items: Vec<String> = LINE3_NETWORK_LABELS
        .iter()
        .flat_map(|label| case.fields.iter().filter(move |(l, v)| l == label && !v.trim().is_empty()))
        .filter_map(|(label, value)| line3_value(value, LINE3_LONG_VALUE_CHARS).map(|v| format!("{label}={v}")))
        .collect();
    (!items.is_empty()).then(|| format!("Network: {}", items.join("; ")))
}

/// `path=value` pieces of a JSON value, at most [`LINE3_ITEM_PIECES`]; a list of scalars as one
/// piece. Values are cut to [`LINE3_VALUE_CHARS`].
fn line3_flatten(value: &serde_json::Value, path: &str, out: &mut Vec<String>) {
    use serde_json::Value as J;
    if out.len() >= LINE3_ITEM_PIECES {
        return;
    }
    let scalar = |v: &J| match v {
        J::String(s) => Some(s.chars().take(LINE3_VALUE_CHARS).collect::<String>()).filter(|s| !s.trim().is_empty()),
        J::Number(n) => Some(n.to_string()),
        J::Bool(b) => Some(b.to_string()),
        _ => None,
    };
    match value {
        J::Object(map) => {
            for (k, v) in map {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                line3_flatten(v, &p, out);
            }
        }
        J::Array(items) if items.iter().all(|i| !matches!(i, J::Object(_) | J::Array(_))) => {
            let each: Vec<String> = items.iter().take(8).filter_map(scalar).collect();
            if !each.is_empty() {
                out.push(format!("{path}={}", each.join(",")));
            }
        }
        J::Array(items) => {
            for (i, v) in items.iter().take(8).enumerate() {
                line3_flatten(v, &format!("{path}[{i}]"), out);
            }
        }
        other => {
            if let Some(text) = scalar(other) {
                out.push(format!("{path}={text}"));
            }
        }
    }
}

/// One flattened item as it may be sent: scrubbed of secrets ([`line3_value`]) piece by piece,
/// and cut to [`LINE3_ITEM_CHARS`].
fn line3_item(value: &serde_json::Value) -> Option<String> {
    let mut pieces = Vec::new();
    line3_flatten(value, "", &mut pieces);
    let kept: Vec<String> = pieces.iter().filter_map(|p| line3_value(p, LINE3_VALUE_CHARS)).collect();
    (!kept.is_empty()).then(|| line3_cut(&kept.join(", "), LINE3_ITEM_CHARS))
}

/// Line 3's part of the evidence document the lines were shown (Wave 39D): each item's kind and
/// its message's facts (the seed's program, file, login, privilege change or line; the network,
/// its peers with their location; the baseline, history, nearby cases and rules), the seed first.
fn line3_document_part(text: &str) -> Option<String> {
    let doc: serde_json::Value = serde_json::from_str(text).ok()?;
    let items = doc.get("items").and_then(serde_json::Value::as_array)?;
    let mut out = Vec::new();
    for item in items.iter().take(12) {
        let kind = item.get("kind").and_then(serde_json::Value::as_str).filter(|k| line3_code_ok(k)).unwrap_or("item");
        let message = match item.get("message") {
            Some(serde_json::Value::String(m)) => serde_json::from_str::<serde_json::Value>(m).ok(),
            Some(other) => Some(other.clone()),
            None => None,
        };
        if let Some(facts) = message.as_ref().and_then(line3_item) {
            out.push(format!("{kind}{{{facts}}}"));
        }
    }
    (!out.is_empty()).then(|| format!("Review evidence: {}", out.join(" ")))
}

/// Line 3's part of the case's naming record as the sensor sent it (Wave 39D): its source and
/// every member of its `data` (unit, program, executable, message, the audit call's arguments,
/// executable and socket address, a file change's path, a connection's ends and process).
fn line3_record_part(body: &serde_json::Value) -> Option<String> {
    let mut shown = serde_json::Map::new();
    for key in ["source", "kind", "data"] {
        if let Some(v) = body.get(key) {
            shown.insert(key.to_owned(), v.clone());
        }
    }
    line3_item(&serde_json::Value::Object(shown)).map(|facts| format!("Sensor record: {facts}"))
}

/// Line 2's part of the packet (Wave 38A). When line 2 answered: its reading, confidence, its
/// reading of the rule, the action it proposes, and its own words, its summary and its doubts,
/// scrubbed ([`scrub_line3_text`]), so that line 3 reads why line 2 thought so. When it has not:
/// [`LINE3_NO_LINE2`], with the case's result (its outcome, reason and summary, scrubbed) when
/// the case has one.
fn line3_line2_text(answer: Option<&spud_console::case_detail::ModelAnswer>, case: &spud_console::live::LiveCase) -> String {
    let mut parts = Vec::new();
    match answer {
        Some(answer) => {
            let code = |text: &str| Some(text.trim().to_ascii_lowercase()).filter(|t| line3_code_ok(t));
            let disposition = code(&answer.disposition).unwrap_or_else(|| "unstated".into());
            let mut head = format!("Line 2 read the case as {disposition}, with {} confidence", confidence_code(answer.confidence.as_deref()));
            if answer.abstain {
                head.push_str(", and held back from deciding");
            }
            if let Some(r) = answer.rule_assessment.as_deref().and_then(code) {
                head.push_str(&format!("; rule_assessment={r}"));
            }
            if let Some(p) = answer.proposed_action.as_deref().and_then(code) {
                head.push_str(&format!("; proposed_action={p}"));
            }
            head.push('.');
            parts.push(head);
            if let Some(summary) = answer.summary.as_deref().and_then(|s| line3_value(s, LINE3_SUMMARY_PART_CHARS)) {
                parts.push(format!("Summary: {summary}"));
            }
            let doubts: Vec<String> = answer.uncertainty.iter().take(4).filter_map(|u| line3_value(u, LINE3_DOUBT_CHARS)).collect();
            if !doubts.is_empty() {
                parts.push(format!("Uncertainty: {}", doubts.join("; ")));
            }
        }
        None => {
            parts.push(LINE3_NO_LINE2.to_owned());
            let mut result = Vec::new();
            if let Some(s) = case.result_status.as_deref().and_then(line3_reason_code) {
                result.push(format!("outcome={s}"));
            }
            if let Some(r) = case.result_reason.as_deref().and_then(|r| line3_value(r, LINE3_VALUE_CHARS)) {
                result.push(format!("reason={r}"));
            }
            if !result.is_empty() {
                parts.push(format!("Case result: {}", result.join("; ")));
            }
            if let Some(summary) = case.result_summary.as_deref().and_then(|s| line3_value(s, LINE3_SUMMARY_PART_CHARS)) {
                parts.push(format!("Result summary: {summary}"));
            }
        }
    }
    line3_join(&parts)
}

/// Line 2's part as codes alone: its reading and confidence, or [`LINE3_NO_LINE2`].
fn line3_line2_codes(line2: Option<&Line2Reading>) -> String {
    line2.map_or_else(
        || LINE3_NO_LINE2.to_owned(),
        |l| format!("Line 2 read the case as {}, with {} confidence.", l.disposition, l.confidence),
    )
}

/// What goes to an agent as the packet's texts.
struct Line3Words {
    /// The alert's codes alone ([`line3_case_context`]): line 1's part when the rest cannot go.
    codes: String,
    /// Line 1's part with all that is known ([`line3_line1`]).
    line1: String,
    /// Line 2's part ([`line3_line2_text`]).
    line2: String,
}

/// What the hot queue holds about a case besides its event ([`UiLine3AutoDecide::line3_facts`]).
#[derive(Default)]
struct Line3Facts {
    /// Line 1's record.
    front: Option<spud_console::front_line::FrontLineAnswer>,
    /// The playbook's outcome.
    playbook: Option<Line3Playbook>,
    /// How many of its parts were new on its machine.
    new_parts: Option<i64>,
    /// The evidence document the lines were shown (`manager_review_sent`, else the newest
    /// `manager_front_sent`), as stored (Wave 39D).
    document: Option<String>,
    /// The case's naming record (`manager_case_facts.record`).
    named: Option<i64>,
    /// That record's body as the sensor sent it (`agent_records`), when it can be read.
    record: Option<serde_json::Value>,
}

/// A playbook's recorded outcome of a case (`manager_playbook_outcomes`), as stored.
struct Line3Playbook {
    playbook: String,
    outcome: String,
    /// `check=answer:why;...` ([`crate::playbook::answers_text`]).
    checks: String,
    reason: String,
    proposed: Option<String>,
}

/// The packet an agent is sent for a case ([`line3_packet`]). Its evidence digest is line 2's
/// when line 2 read the case, else the digest of line 1's part sent. Fails closed, a step at a
/// time: when the packet's check refuses the words (something in them still looks like a secret,
/// or they do not fit), less goes: line 1's part as the alert's codes alone, then line 2's as its
/// reading's codes alone, then line 1's as fixed words. Nothing the check refuses leaves.
fn line3_packet_with_context(
    case_id: &str,
    severity: spud_proto::types::Severity,
    words: &Line3Words,
    line2: Option<&Line2Reading>,
    now: f64,
) -> std::result::Result<spud_ai::escalation::EscalationPacket, spud_console::bridges::BridgeError> {
    let line2_codes = line3_line2_codes(line2);
    let tries = [
        (words.line1.as_str(), words.line2.as_str()),
        (words.codes.as_str(), words.line2.as_str()),
        (words.codes.as_str(), line2_codes.as_str()),
        (LINE3_FIXED_LINE1, line2_codes.as_str()),
    ];
    let mut refused = spud_console::bridges::BridgeError("escalation_secret");
    for (line1, line2_text) in tries {
        let own = spud_proto::digest::sha256_hex(line1.as_bytes()).as_str().to_owned();
        let digest = line2.map_or(own.as_str(), |l| l.digest.as_str());
        match line3_packet(case_id, severity, digest, line1, line2_text, now) {
            Err(e) if matches!(e.code(), "escalation_secret" | "invalid_escalation_text") => refused = e,
            other => return other,
        }
    }
    Err(refused)
}

/// The packet an agent is sent: the case's id, severity and evidence digest, line 1's part
/// (`line1`) and line 2's (`line2`). Checked before it leaves
/// ([`spud_ai::escalation::EscalationPacket::validate`]).
fn line3_packet(
    case_id: &str,
    severity: spud_proto::types::Severity,
    digest: &str,
    line1: &str,
    line2: &str,
    now: f64,
) -> std::result::Result<spud_ai::escalation::EscalationPacket, spud_console::bridges::BridgeError> {
    let packet = spud_ai::escalation::EscalationPacket {
        schema: spud_ai::escalation::ESCALATION_SCHEMA.to_owned(),
        case_id: case_id.to_owned(),
        severity,
        scenario_code: LINE3_ASKED_SCENARIO.to_owned(),
        evidence_digest: digest.to_owned(),
        line1_summary: line1.to_owned(),
        line2_proposal_summary: line2.to_owned(),
        escalation_reason: LINE3_REASON.to_owned(),
        created_at_utc: utc_text(now),
        read_only_advisory: true,
        execution_authority: spud_ai::escalation::EXECUTION_AUTHORITY.to_owned(),
    };
    packet.validate().map_err(|e| spud_console::bridges::BridgeError(e.code()))?;
    Ok(packet)
}

/// RFC 3339 text (UTC, whole seconds) of seconds since 1970.
fn utc_text(now: f64) -> String {
    let secs = if now.is_finite() { (now.max(0.0)).floor() as i64 } else { 0 };
    let (day, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    format!("{}T{:02}:{:02}:{:02}Z", crate::brief_days::date(day), rest / 3600, rest % 3600 / 60, rest % 60)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "live_console_bridges_tests.rs"]
mod tests;
