//! The console's provider studio and random black-box inspection, for `spudd live-console`
//! (Wave 26C). Each is off unless the console's settings name it (`allow_provider_studio`,
//! `allow_blackbox_spot_audit`), and every press reaches here only after the console checked
//! the session, its token and the admin unlock.
//!
//! **The studio** lists every provider of [`spud_ai::provider_catalog::PROVIDERS`]. An account
//! sign-in goes through the same [`OAuthBridge`] as the device sign-in card: the owner's own OAuth
//! apps (`oauth-providers.toml`), tokens kept in `model_keys_dir`, a PKCE verifier and a device
//! code never leaving this process. A PKCE sign-in runs in paste mode: the browser comes back to
//! [`PASTE_REDIRECT`], which need not load, and the owner pastes that address in the console. A
//! key typed for a check is used for that one request and dropped (it is wiped on drop); nothing
//! a provider says reaches the console but an outcome code, a time, a count and model ids.
//!
//! **The inspection** queues one spot audit of a sensor picked at random, exactly as
//! `spudd blackbox-audit --random` does ([`crate::blackbox_pull::audit::cli_spot_audit`]), with
//! that verb's default bounds.
//!
//! **Wave 30A**, under the same switch: the sensors that report a black box (as
//! `spudd blackbox-storage` reads them), the pull of one named sensor's black box over 5, 15, 30
//! or 60 minutes (as `spudd blackbox-audit --device` queues it, without the random pick's
//! cooldown), and a bounded, read-only search of what the pulls brought back
//! ([`blackbox::search`]). Each checks the switch and the manager's current site first.
use super::*;
use spud_ai::inference::http::{NetworkAccess, ProviderConnection, VerifyOutcome};
use spud_ai::oauth::{PkceMode, ReasoningEffort};
use spud_ai::provider_catalog::{AuthMethod, PROVIDERS, ProviderCategory, ProviderSpec};
use spud_console::bridges::{
    self as ui, BridgeError, OAuthPoll, ProviderFieldView, ProviderGroup, ProviderMethods, ProviderTile, StudioKey, StudioModels,
    StudioPending, StudioTeam, StudioVerify,
};

/// Where a PKCE sign-in in paste mode sends the browser back to. It need not load: the owner
/// copies the address from the address bar. Loopback, as the provider's rules for a local app ask.
pub const PASTE_REDIRECT: &str = "http://127.0.0.1:3000/spudguard/callback";
/// A model list older than this is drawn as stale.
const MODELS_FRESH_SECS: i64 = 300;
/// Providers whose model lists are kept, at most (one per provider of the catalog).
const MAX_MODEL_LISTS: usize = 64;

fn ui_error(code: &'static str) -> BridgeError {
    BridgeError(code)
}

fn ai_error(e: &spud_ai::error::AiError) -> BridgeError {
    BridgeError(e.code())
}

/// The console's section for a provider of the catalog.
fn group(spec: &ProviderSpec) -> ProviderGroup {
    match spec.category {
        ProviderCategory::AccountSignIn => ProviderGroup::AccountSignIn,
        ProviderCategory::ApiKey => ProviderGroup::CloudApiKey,
        ProviderCategory::EnterpriseCloud => ProviderGroup::Enterprise,
        ProviderCategory::LocalServer | ProviderCategory::Custom => ProviderGroup::LocalServer,
    }
}

fn methods(spec: &ProviderSpec) -> ProviderMethods {
    let has = |m: AuthMethod| spec.auth_methods.contains(&m);
    ProviderMethods {
        device_code: has(AuthMethod::DeviceCode),
        pkce: has(AuthMethod::Pkce),
        pkce_paste: has(AuthMethod::PkcePasteCode),
        api_key: has(AuthMethod::ApiKey),
        local_url: has(AuthMethod::LocalUrl),
        service_account: has(AuthMethod::ServiceAccount),
    }
}

/// The efforts a provider takes: all three when it takes any.
fn efforts(spec: &ProviderSpec) -> &'static [ReasoningEffort] {
    if spec.supports_reasoning_effort { &[ReasoningEffort::Low, ReasoningEffort::Medium, ReasoningEffort::High] } else { &[] }
}

fn effort_word(e: ReasoningEffort) -> &'static str {
    match e {
        ReasoningEffort::Default => "default",
        ReasoningEffort::Low => "low",
        ReasoningEffort::Medium => "medium",
        ReasoningEffort::High => "high",
    }
}

fn effort_of(word: &str) -> Option<ReasoningEffort> {
    Some(match word {
        "default" => ReasoningEffort::Default,
        "low" => ReasoningEffort::Low,
        "medium" => ReasoningEffort::Medium,
        "high" => ReasoningEffort::High,
        _ => return None,
    })
}

fn outcome_code(v: &VerifyOutcome) -> &'static str {
    match v {
        VerifyOutcome::Verified { .. } => "verified",
        VerifyOutcome::VerifiedNoModelList { .. } => "verified_no_model_list",
        VerifyOutcome::RejectedInvalidKey => "rejected_invalid_key",
        VerifyOutcome::RejectedPermissionOrQuota => "rejected_permission_or_quota",
        VerifyOutcome::RateLimited => "rate_limited",
        VerifyOutcome::UnverifiableUntilFirstCall => "unverifiable_until_first_call",
    }
}

/// A provider's model ids as last listed: when, the first ids, how many in all.
type Listed = (i64, Vec<String>, usize);

/// The studio, live.
pub struct UiProviderStudio {
    allow_external: bool,
    oauth: Arc<OAuthBridge>,
    roots: rustls::RootCertStore,
    /// Each provider's model ids as last listed.
    models: Mutex<BTreeMap<String, Listed>>,
}

impl UiProviderStudio {
    /// Wrap a shared [`OAuthBridge`] (shared with [`UiOAuth`]).
    pub(in crate::live_console) fn from_bridge(oauth: Arc<OAuthBridge>, allow_external: bool) -> Self {
        let roots = oauth.roots().clone();
        UiProviderStudio {
            allow_external,
            oauth,
            roots,
            models: Mutex::new(BTreeMap::new()),
        }
    }

    fn spec(id: &str) -> std::result::Result<&'static ProviderSpec, BridgeError> {
        spud_ai::provider_catalog::provider(id).map_err(|e| ai_error(&e))
    }

    /// Resolve a catalog provider (by tile id) or a configured custom OAuth/OIDC provider (by its
    /// configured id). Returns `(cache_key, OAuthProvider)`.
    fn resolve_oauth_app(&self, provider: &str) -> std::result::Result<(String, OAuthProvider), BridgeError> {
        let catalog = self.oauth.providers_snapshot().map_err(|e| bridge_error(&e))?;
        if let Ok(spec) = Self::spec(provider) {
            let app = spec.sign_in(&catalog).cloned().ok_or(ui_error("oauth_not_configured"))?;
            return Ok((spec.id.to_owned(), app));
        }
        let app = catalog.into_iter().find(|p| p.id() == provider && p.is_ready()).ok_or(ui_error("oauth_not_configured"))?;
        Ok((provider.to_owned(), app))
    }

    fn access(&self) -> NetworkAccess {
        // As `/settings/models/test`: a local preset reaches this machine (`127.0.0.1`, `[::1]`)
        // and nothing else of the network; a server elsewhere is reached only as an external
        // model, over public HTTPS, with `allow_external_models`. No form names a LAN address.
        NetworkAccess { allow_external: self.allow_external, allow_lan: false }
    }

    fn pending(&self, oauth_id: &str, now: i64) -> Option<StudioPending> {
        let left = |at: i64| u64::try_from(at.saturating_sub(now)).unwrap_or(0);
        if let Some(d) = self.oauth.device_pending(oauth_id) {
            return Some(StudioPending { verification_uri: d.verification_uri, user_code: Some(d.user_code), expires_in_secs: left(d.expires_at), paste: false });
        }
        self.oauth.pkce_pending(oauth_id, now).map(|(uri, exp)| StudioPending {
            verification_uri: uri,
            user_code: None,
            expires_in_secs: left(exp),
            paste: true,
        })
    }

    fn models_of(&self, id: &str, now: i64) -> Option<StudioModels> {
        let list = self.models.lock().ok()?;
        list.get(id).map(|(at, ids, total)| StudioModels { ids: ids.clone(), total: *total, stale: now.saturating_sub(*at) > MODELS_FRESH_SECS })
    }

    fn keep_models(&self, id: &str, found: &[spud_ai::inference::http::DiscoveredModel], now: i64) -> StudioModels {
        let ids: Vec<String> = found.iter().take(ui::MAX_STUDIO_MODELS).map(|m| m.id.clone()).collect();
        if let Ok(mut list) = self.models.lock()
            && (list.contains_key(id) || list.len() < MAX_MODEL_LISTS)
        {
            list.insert(id.to_owned(), (now, ids.clone(), found.len()));
        }
        StudioModels { ids, total: found.len(), stale: false }
    }

    /// A signed-in connection to `app`, automatically refreshing its token when near expiry.
    fn signed_in(&self, app: &OAuthProvider, now: i64) -> std::result::Result<ProviderConnection, BridgeError> {
        let client = OAuthClient::new(app.clone(), self.roots.clone()).map_err(|e| ai_error(&e))?;
        let outcome = on_own_thread(client.refresh_token_if_needed(self.oauth.store(), now))
            .ok_or(ui_error("oauth_timeout"))?
            .map_err(|e| ai_error(&e))?;
        let tokens = match outcome {
            spud_ai::oauth::RefreshOutcome::Valid(t) | spud_ai::oauth::RefreshOutcome::Refreshed(t) => t,
            spud_ai::oauth::RefreshOutcome::NotSignedIn => return Err(ui_error("oauth_not_signed_in")),
            spud_ai::oauth::RefreshOutcome::SignInAgain => return Err(ui_error("oauth_sign_in_again")),
        };
        ProviderConnection::from_oauth(app, &tokens, &BTreeMap::new(), now, self.access(), self.roots.clone()).map_err(|e| ai_error(&e))
    }

    fn tile(&self, spec: &ProviderSpec, catalog: &[OAuthProvider], now: i64) -> ProviderTile {
        let app = spec.sign_in(catalog);
        let connected = spec.oauth_id.is_some_and(|id| self.oauth.store.load(id).ok().flatten().is_some());
        ProviderTile {
            id: spec.id.to_owned(),
            name: spec.display_name.to_owned(),
            group: group(spec),
            methods: methods(spec),
            sign_in_ready: app.is_some(),
            needs_oauth_app: spec.oauth_id.is_some() && app.is_none(),
            connected,
            account: None,
            leaves_local_network: spec.leaves_local_network,
            efforts: efforts(spec).iter().map(|e| effort_word(*e).to_owned()).collect(),
            help: spec.key_help_hint.to_owned(),
            fields: spec
                .fields
                .iter()
                .map(|f| ProviderFieldView {
                    name: f.name.to_owned(),
                    label: f.label.to_owned(),
                    options: f.options.iter().map(|o| (*o).to_owned()).collect(),
                    required: f.required,
                })
                .collect(),
            pending: spec.oauth_id.and_then(|id| self.pending(id, now)),
            models: self.models_of(spec.id, now),
        }
    }
}

impl ui::ProviderStudioUiBridge for UiProviderStudio {
    fn tiles(&self) -> Vec<ProviderTile> {
        let now = unix_now();
        let catalog = self.oauth.providers_snapshot().unwrap_or_default();
        PROVIDERS.iter().map(|spec| self.tile(spec, &catalog, now)).collect()
    }

    fn custom_providers(&self) -> Vec<ProviderTile> {
        let now = unix_now();
        let catalog = self.oauth.providers_snapshot().unwrap_or_default();
        catalog
            .into_iter()
            .filter(|p| !PROVIDERS.iter().any(|s| s.oauth_id == Some(p.id())))
            .map(|p| {
                let connected = self.oauth.store.load(p.id()).ok().flatten().is_some();
                let is_pkce = p.flow() == OAuthFlow::Pkce;
                ProviderTile {
                    id: p.id().to_owned(),
                    name: p.label().to_owned(),
                    group: ProviderGroup::LocalServer,
                    methods: ProviderMethods {
                        device_code: !is_pkce,
                        pkce: is_pkce,
                        pkce_paste: is_pkce,
                        api_key: false,
                        local_url: false,
                        service_account: false,
                    },
                    sign_in_ready: p.is_ready(),
                    needs_oauth_app: !p.is_ready(),
                    connected,
                    account: None,
                    leaves_local_network: true,
                    efforts: Vec::new(),
                    help: "Custom OAuth / OIDC provider configured for advice-only models.".to_owned(),
                    fields: Vec::new(),
                    pending: self.pending(p.id(), now),
                    models: self.models_of(p.id(), now),
                }
            })
            .collect()
    }

    fn save_app(&self, app: &ui::StudioOAuthApp) -> std::result::Result<(), BridgeError> {
        let target_id = if let Ok(spec) = Self::spec(&app.provider) {
            spec.oauth_id.ok_or(ui_error("oauth_not_configured"))?.to_owned()
        } else {
            app.provider.clone()
        };
        if target_id == spud_ai::oauth::OPENROUTER_PKCE {
            return Err(ui_error("oauth_built_in_provider_is_fixed"));
        }
        let flow = match app.flow.as_deref() {
            None => None,
            Some("pkce") => Some(OAuthFlow::Pkce),
            Some("device") => Some(OAuthFlow::Device),
            Some(_) => return Err(ui_error("oauth_wrong_flow")),
        };
        let entry = spud_ai::oauth::OAuthProviderConfig {
            id: target_id,
            label: app.label.clone(),
            flow,
            client_id: Some(app.client_id.clone()),
            authorize_url: app.authorize_url.clone(),
            device_authorization_url: app.device_authorization_url.clone(),
            token_url: app.token_url.clone(),
            scopes: app.scopes.clone(),
            api_base: app.api_base.clone(),
            redirect_uri: app.redirect_uri.clone(),
            resource: app.resource.clone(),
            allowed_verification_hosts: Vec::new(),
            ca_file: None,
        };
        self.oauth.save_console_app(entry).map_err(|e| bridge_error(&e))
    }

    fn match_callback(&self, query: &str) -> Option<String> {
        let oauth_id = self.oauth.match_pkce_callback(query)?;
        Some(
            PROVIDERS
                .iter()
                .find(|s| s.oauth_id == Some(oauth_id.as_str()))
                .map_or(oauth_id, |s| s.id.to_owned()),
        )
    }

    fn begin_sign_in(&self, provider: &str) -> std::result::Result<StudioPending, BridgeError> {
        let oauth_id = if let Ok(spec) = Self::spec(provider) {
            spec.oauth_id.ok_or(ui_error("oauth_not_configured"))?.to_owned()
        } else {
            provider.to_owned()
        };
        let seen = self.oauth.disconnects(&oauth_id).map_err(|e| bridge_error(&e))?;
        let (_, app) = self.resolve_oauth_app(provider)?;
        let id = app.id().to_owned();
        let now = unix_now();
        match app.flow() {
            OAuthFlow::Device => {
                let started = on_own_thread(oauth_start_device(&self.oauth, &id, now)).ok_or(ui_error("oauth_timeout"))?.map_err(|e| bridge_error(&e))?;
                Ok(StudioPending {
                    verification_uri: started.verification_uri,
                    user_code: Some(started.user_code),
                    expires_in_secs: u64::try_from(started.expires_at.saturating_sub(now)).unwrap_or(0),
                    paste: false,
                })
            }
            OAuthFlow::Pkce => {
                let redirect = app.redirect_uri().unwrap_or(PASTE_REDIRECT);
                let session = PkceSession::start_with_mode(&app, redirect, PkceMode::PasteCode, now).map_err(|e| ai_error(&e))?;
                let pending = StudioPending {
                    verification_uri: session.authorize_url().to_owned(),
                    user_code: None,
                    expires_in_secs: u64::try_from(session.expires_at().saturating_sub(now)).unwrap_or(0),
                    paste: true,
                };
                self.oauth
                    .keep_unless_disconnected(&self.oauth.pkce, session, seen, PkceSession::provider_id, PkceSession::expires_at, now)
                    .map_err(|e| bridge_error(&e))?;
                Ok(pending)
            }
        }
    }

    fn finish_paste(&self, provider: &str, pasted: &str) -> std::result::Result<OAuthPoll, BridgeError> {
        let (_, app) = self.resolve_oauth_app(provider)?;
        if app.flow() != OAuthFlow::Pkce {
            return Err(ui_error("oauth_wrong_flow"));
        }
        let id = app.id().to_owned();
        // The sign-in under way is used up, whatever comes of it.
        let (session, seen) = self.oauth.take_checked(&self.oauth.pkce, &id, PkceSession::provider_id).map_err(|e| bridge_error(&e))?;
        let client = self.oauth.client(&id).map_err(|e| bridge_error(&e))?;
        let tokens = on_own_thread(client.finish_pkce_paste(session, pasted, unix_now())).ok_or(ui_error("oauth_timeout"))?.map_err(|e| ai_error(&e))?;
        self.oauth.save_unless_disconnected(&id, seen, || Ok(self.oauth.store.save(&tokens)?)).map_err(|e| bridge_error(&e))?;
        Ok(OAuthPoll::Connected)
    }

    fn poll(&self, provider: &str) -> std::result::Result<OAuthPoll, BridgeError> {
        let (_, app) = self.resolve_oauth_app(provider)?;
        if app.flow() != OAuthFlow::Device {
            return Err(ui_error("oauth_wrong_flow"));
        }
        let polled = on_own_thread(oauth_poll_device(&self.oauth, app.id(), unix_now())).ok_or(ui_error("oauth_timeout"))?.map_err(|e| bridge_error(&e))?;
        Ok(match polled {
            DeviceProgress::Pending { .. } => OAuthPoll::Pending,
            DeviceProgress::SignedIn => OAuthPoll::Connected,
            DeviceProgress::Denied => OAuthPoll::Denied,
            DeviceProgress::Expired => OAuthPoll::Expired,
        })
    }

    fn cancel(&self, provider: &str) -> std::result::Result<(), BridgeError> {
        let (cache_key, oauth_id) = if let Ok(spec) = Self::spec(provider) {
            (spec.id.to_owned(), spec.oauth_id.ok_or(ui_error("oauth_not_configured"))?.to_owned())
        } else {
            (provider.to_owned(), provider.to_owned())
        };
        oauth_disconnect(&self.oauth, &oauth_id).map(|_| ()).map_err(|e| bridge_error(&e))?;
        if let Ok(mut list) = self.models.lock() {
            list.remove(&cache_key);
        }
        Ok(())
    }

    fn verify(&self, provider: &str, key: Option<&StudioKey>) -> std::result::Result<StudioVerify, BridgeError> {
        let now = unix_now();
        let (cache_key, connection) = match key {
            Some(k) => {
                let spec = Self::spec(provider)?;
                let fields: BTreeMap<String, String> = k.fields.iter().cloned().collect();
                let conn = ProviderConnection::new(spec.id, &fields, k.key.clone(), self.access(), self.roots.clone()).map_err(|e| ai_error(&e))?;
                (spec.id.to_owned(), conn)
            }
            None => {
                let (cache_key, app) = self.resolve_oauth_app(provider)?;
                (cache_key, self.signed_in(&app, now)?)
            }
        };
        let outcome = on_own_thread(spud_ai::inference::http::provider_verify::verify_provider_connection(&connection))
            .ok_or(ui_error("provider_timeout"))?
            .map_err(|e| ai_error(&e))?;
        let (latency_ms, models) = match &outcome {
            VerifyOutcome::Verified { discovered_models, latency_ms } => {
                // Only a signed-in session's list is kept: a key typed for a check is not this
                // provider's connection.
                if key.is_none() {
                    self.keep_models(&cache_key, discovered_models, now);
                }
                (Some(*latency_ms), Some(discovered_models.len()))
            }
            VerifyOutcome::VerifiedNoModelList { latency_ms } => (Some(*latency_ms), None),
            _ => (None, None),
        };
        Ok(StudioVerify { outcome: outcome_code(&outcome).to_owned(), latency_ms, models })
    }

    fn refresh_models(&self, provider: &str) -> std::result::Result<StudioModels, BridgeError> {
        let (cache_key, app) = self.resolve_oauth_app(provider)?;
        let now = unix_now();
        let connection = self.signed_in(&app, now)?;
        let found = on_own_thread(spud_ai::inference::http::discover_models(&connection)).ok_or(ui_error("provider_timeout"))?.map_err(|e| ai_error(&e))?;
        Ok(self.keep_models(&cache_key, &found, now))
    }

    fn vercel_teams(&self) -> std::result::Result<Vec<StudioTeam>, BridgeError> {
        let (_, app) = self.resolve_oauth_app("vercel")?;
        let connection = self.signed_in(&app, unix_now())?;
        let teams = on_own_thread(connection.vercel_teams()).ok_or(ui_error("provider_timeout"))?.map_err(|e| ai_error(&e))?;
        Ok(teams.into_iter().take(32).map(|t| StudioTeam { id: t.id, name: t.name }).collect())
    }

    fn clamp_effort(&self, provider: &str, wanted: &str) -> String {
        let (Ok(spec), Some(wanted)) = (Self::spec(provider), effort_of(wanted)) else { return "default".to_owned() };
        effort_word(wanted.clamp_to(efforts(spec))).to_owned()
    }
}

// ------------------------------------------------------------- a black box, at random

/// One random spot audit, as `spudd blackbox-audit --random` queues it, with that verb's default
/// bounds: a 30-minute window, the ticket alive for 30 minutes, a storage report at most ten
/// minutes old, and no sensor inspected again within the hour. The site's names for its devices
/// are passed as the verb passes them.
pub struct UiBlackboxAudit {
    section: Arc<ConsoleChangesSection>,
    /// The manager's state and site, read again before every audit.
    reader: crate::live_console::LiveReader,
    request: crate::blackbox_pull::audit::SpotAuditRequest,
}

impl UiBlackboxAudit {
    /// For the manager `reader` reads, its tickets written to `pull_inbox_dir`. Every bound is
    /// checked here, before anything is asked.
    pub(in crate::live_console) fn new(reader: crate::live_console::LiveReader, pull_inbox_dir: &Path, section: Arc<ConsoleChangesSection>) -> Result<Self> {
        gate(section.allow_blackbox_spot_audit, "blackbox_audit_off")?;
        use spud_wire::limits::PULL_ALLOWED_SOURCES;
        let request = crate::blackbox_pull::audit::SpotAuditRequest {
            inbox_dir: pull_inbox_dir.to_owned(),
            window_ms: 1_800_000,
            max_records: 1024,
            max_bytes: 2 * 1024 * 1024,
            sources: PULL_ALLOWED_SOURCES.iter().map(|s| (*s).to_owned()).collect(),
            ttl_ms: 1_800_000,
            max_heartbeat_age_ms: 600_000,
            cooldown_ms: 3_600_000,
        };
        request.validate(reader.state())?;
        Ok(UiBlackboxAudit { reader, request, section })
    }

    /// The same bridge under another section of the site (tests: a switch turned off since).
    #[cfg(test)]
    pub(in crate::live_console) fn under(self, section: ConsoleChangesSection) -> Self {
        UiBlackboxAudit { section: Arc::new(section), ..self }
    }
}

impl ui::BlackboxAuditUiBridge for UiBlackboxAudit {
    fn spot_audit(&self) -> std::result::Result<ui::SpotAuditReceipt, BridgeError> {
        use crate::blackbox_pull::audit::{Target, cli_spot_audit};
        gate(self.section.allow_blackbox_spot_audit, "blackbox_audit_off").map_err(|e| bridge_error(&e))?;
        // The manager may have started on another site since the console did: then nothing is
        // written, neither in its evidence store nor in the pull inbox.
        gate(self.reader.site_matches_manager(), "site_changed").map_err(|e| bridge_error(&e))?;
        let now_ms = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis())).unwrap_or(i64::MAX);
        let started = cli_spot_audit(self.reader.state(), &self.request, &Target::Random, &self.reader.blackbox_site.devices, now_ms).map_err(|e| bridge_error(&e))?;
        Ok(ui::SpotAuditReceipt {
            audit_id: started.audit_id,
            pull_id: started.pull_id,
            // The site's name for it when it has one, else its id.
            machine: started.label.unwrap_or(started.device),
            expires_in_secs: u64::try_from(started.expires_ms.saturating_sub(now_ms) / 1000).unwrap_or(0),
            // How many sensors the pick was made from, inside the store's transaction.
            eligible: started.eligible,
        })
    }

    /// Wave 30A: every sensor that reports a black box, read only as `spudd blackbox-storage`
    /// reads it, named as the site names it.
    fn list_boxes(&self) -> std::result::Result<Vec<ui::BlackboxMachine>, BridgeError> {
        gate(self.section.allow_blackbox_spot_audit, "blackbox_audit_off").map_err(|e| bridge_error(&e))?;
        gate(self.reader.site_matches_manager(), "site_changed").map_err(|e| bridge_error(&e))?;
        let view = crate::blackbox_pull::audit::read_storage_view(self.reader.state(), &self.reader.blackbox_site.devices).map_err(|e| bridge_error(&e))?;
        Ok(blackbox::machines_of(view.sensors))
    }

    /// Wave 30A: pull the black box of the one sensor the owner named, over one of the four
    /// windows, as `spudd blackbox-audit --device` does. No cooldown: the owner asked for this
    /// sensor. One live pull per sensor still holds (the store's unique index).
    ///
    /// Only a sensor that is a current member of the site's device registry
    /// (`[feeds.agents.devices]` of the site the manager runs, checked just above) and that
    /// reports a black box now (a box with a size, reported within the inspection's heartbeat
    /// age) is pulled. One that is only in older storage reports, removed from the site or
    /// silent since, is `blackbox_unknown_device`.
    fn pull_device(&self, req: &ui::BlackboxPullRequest) -> std::result::Result<ui::SpotAuditReceipt, BridgeError> {
        use crate::blackbox_pull::audit::{Target, cli_spot_audit};
        gate(self.section.allow_blackbox_spot_audit, "blackbox_audit_off").map_err(|e| bridge_error(&e))?;
        gate(self.reader.site_matches_manager(), "site_changed").map_err(|e| bridge_error(&e))?;
        if !spud_console::validate::is_sha256_hex(&req.device) {
            return Err(ui_error("bad_device"));
        }
        if !ui::PULL_WINDOWS_SECS.contains(&req.window_secs) {
            return Err(ui_error("bad_window"));
        }
        let window_ms = req.window_secs.checked_mul(1000).and_then(|ms| i64::try_from(ms).ok()).ok_or(ui_error("bad_window"))?;
        let view = crate::blackbox_pull::audit::read_storage_view(self.reader.state(), &self.reader.blackbox_site.devices).map_err(|e| bridge_error(&e))?;
        let now_ms = i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis())).unwrap_or(i64::MAX);
        let registered = self.reader.blackbox_site.devices.contains_key(&req.device);
        let reporting = view.sensors.iter().any(|s| {
            s.device == req.device && s.cap_mib > 0 && (0..=self.request.max_heartbeat_age_ms).contains(&now_ms.saturating_sub(s.received_ms))
        });
        if !registered || !reporting {
            return Err(ui_error("blackbox_unknown_device"));
        }
        let asked = crate::blackbox_pull::audit::SpotAuditRequest { window_ms, cooldown_ms: 0, ..self.request.clone() };
        let started = cli_spot_audit(self.reader.state(), &asked, &Target::Device(req.device.clone()), &self.reader.blackbox_site.devices, now_ms)
            .map_err(|e| bridge_error(&e))?;
        Ok(ui::SpotAuditReceipt {
            audit_id: started.audit_id,
            pull_id: started.pull_id,
            machine: started.label.unwrap_or(started.device),
            expires_in_secs: u64::try_from(started.expires_ms.saturating_sub(now_ms) / 1000).unwrap_or(0),
            eligible: 1,
        })
    }

    /// Wave 30A: the newest pulls and one page of what they brought back, read only.
    fn search_pulled(&self, query: &ui::BlackboxSearchQuery) -> std::result::Result<ui::BlackboxSearchPage, BridgeError> {
        gate(self.section.allow_blackbox_spot_audit, "blackbox_audit_off").map_err(|e| bridge_error(&e))?;
        gate(self.reader.site_matches_manager(), "site_changed").map_err(|e| bridge_error(&e))?;
        let query = query.checked()?;
        blackbox::search(self.reader.state(), &self.reader.blackbox_site.devices, &query).map_err(|e| bridge_error(&e))
    }
}

// ------------------------------------------------------------- what the pulls brought back

#[path = "live_console_blackbox.rs"]
mod blackbox;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_console_catalog_and_the_manager_catalog_name_the_same_38_providers_in_the_same_sections() {
        assert_eq!(PROVIDERS.len(), 38);
        let console: Vec<(&str, ProviderGroup, ProviderMethods, bool)> =
            spud_console::bridges::catalog::PROVIDERS.iter().map(|(id, _, g, m, effort, _)| (*id, *g, *m, *effort)).collect();
        let manager: Vec<(&str, ProviderGroup, ProviderMethods, bool)> =
            PROVIDERS.iter().map(|s| (s.id, group(s), methods(s), s.supports_reasoning_effort)).collect();
        assert_eq!(console, manager);
        for s in PROVIDERS {
            assert!(spud_console::bridges::is_provider_id(s.id), "{}", s.id);
        }
    }

    /// M1: the studio's check of a local server reaches no address of the LAN, whatever the
    /// form names: a private literal is refused before any connection is made.
    #[test]
    fn the_studio_reaches_this_machine_and_no_address_of_the_lan() {
        let dir = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let section = ConsoleChangesSection { model_keys_dir: Some(dir.path().join("keys")), allow_external_models: true, ..Default::default() };
        let studio = UiProviderStudio {
            allow_external: true,
            oauth: Arc::new(OAuthBridge::open(&section, &OAuthProvidersConfig::default(), rustls::RootCertStore::empty()).unwrap()),
            roots: rustls::RootCertStore::empty(),
            models: Mutex::new(BTreeMap::new()),
        };
        assert!(!studio.access().allow_lan);
        let ula = [
            ("custom", format!("https://[{}]/v1", std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10))),
            ("ollama", format!("https://[{}]:11434", std::net::Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 1))),
            ("vllm", format!("https://[{}]/v1", std::net::Ipv6Addr::new(0xfdff, 0, 0, 0, 0, 0, 0, 2))),
        ];
        for (id, base) in &ula {
            let typed = StudioKey { fields: vec![("base_url".to_owned(), base.to_owned())], key: Some(zeroize::Zeroizing::new("sk-example".to_owned())) };
            let refused = ui::ProviderStudioUiBridge::verify(&studio, id, Some(&typed)).unwrap_err();
            assert_eq!(refused.code(), "ssrf_blocked", "{id} {base}");
        }
        // This machine is still a local server's place.
        let local = ProviderConnection::new("ollama", &BTreeMap::from([("base_url".to_owned(), "http://127.0.0.1:11434".to_owned())]), None, studio.access(), rustls::RootCertStore::empty());
        assert!(local.is_ok());
    }

    #[test]
    fn an_effort_is_clamped_to_what_the_provider_takes() {
        let openai = spud_ai::provider_catalog::provider("openai").unwrap();
        let anthropic = spud_ai::provider_catalog::provider("anthropic").unwrap();
        assert_eq!(effort_word(ReasoningEffort::High.clamp_to(efforts(openai))), "high");
        assert_eq!(effort_word(ReasoningEffort::High.clamp_to(efforts(anthropic))), "default");
        assert_eq!(effort_of("max"), None);
    }

    #[test]
    fn saving_chatgpt_and_custom_oidc_apps_activates_pkce_and_matches_callbacks() {
        use ui::ProviderStudioUiBridge;
        let dir = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let keys = dir.path().join("keys");
        let section = ConsoleChangesSection { model_keys_dir: Some(keys.clone()), allow_external_models: true, ..Default::default() };
        let shared = Arc::new(OAuthBridge::open_with_file(&section, None, rustls::RootCertStore::empty()).unwrap());
        let studio = UiProviderStudio::from_bridge(Arc::clone(&shared), true);

        // Before saving: ChatGPT needs an OAuth client ID.
        let before = studio.tiles().into_iter().find(|t| t.id == "chatgpt").unwrap();
        assert!(!before.sign_in_ready && before.needs_oauth_app);

        // Save ChatGPT client ID with custom console callback URI: immediately ready, no restart!
        studio
            .save_app(&ui::StudioOAuthApp {
                provider: "chatgpt".into(),
                label: None,
                flow: Some("pkce".into()),
                client_id: "oaiapp_example_public_id".into(),
                scopes: Vec::new(),
                authorize_url: None,
                device_authorization_url: None,
                token_url: None,
                api_base: None,
                redirect_uri: Some("http://127.0.0.1:8080/models/studio/callback".into()),
                resource: None,
            })
            .unwrap();
        let after = studio.tiles().into_iter().find(|t| t.id == "chatgpt").unwrap();
        assert!(after.sign_in_ready && !after.needs_oauth_app);

        // Starting PKCE targets OpenAI's official authorize endpoint with RFC 8707 resource and custom redirect_uri.
        let pending = studio.begin_sign_in("chatgpt").unwrap();
        assert!(pending.paste && pending.user_code.is_none());
        assert!(pending.verification_uri.starts_with("https://auth.openai.com/api/accounts/authorize?"));
        assert!(pending.verification_uri.contains("resource=https%3A%2F%2Fapi.openai.com%2Fv1"));
        assert!(pending.verification_uri.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fmodels%2Fstudio%2Fcallback"));

        // Extract state from authorize URL and confirm constant-time callback matching maps back to "chatgpt".
        let state = pending
            .verification_uri
            .split('&')
            .find_map(|p| p.strip_prefix("state="))
            .unwrap();
        assert_eq!(studio.match_callback(&format!("code=abc123&state={state}&iss=https%3A%2F%2Fauth.openai.com")), Some("chatgpt".into()));
        assert_eq!(studio.match_callback("code=abc123&state=wrong-state"), None);
        assert_eq!(studio.match_callback(&format!("error=access_denied&state={state}")), None);
        // Unknown query params and oversized/control OIDC metadata values are strictly rejected.
        assert_eq!(studio.match_callback(&format!("code=abc123&state={state}&rogue=1")), None);
        assert_eq!(studio.match_callback(&format!("code=abc123&state={state}&scope=ok%0Anewline")), None);
        let huge = "a".repeat(513);
        assert_eq!(studio.match_callback(&format!("code=abc123&state={state}&iss={huge}")), None);

        // Save a custom hyphenated OIDC provider: appears in custom_providers() and matches callbacks too.
        studio
            .save_app(&ui::StudioOAuthApp {
                provider: "company-oidc".into(),
                label: Some("Company OIDC".into()),
                flow: Some("pkce".into()),
                client_id: "corp-public-client".into(),
                scopes: vec!["openid".into(), "models".into()],
                authorize_url: Some("https://id.example.test/oauth/authorize".into()),
                device_authorization_url: None,
                token_url: Some("https://id.example.test/oauth/token".into()),
                api_base: Some("https://ai.example.test/v1".into()),
                redirect_uri: None,
                resource: None,
            })
            .unwrap();
        let custom = studio.custom_providers();
        assert_eq!(custom.len(), 1);
        assert_eq!(custom[0].id, "company-oidc");
        assert_eq!(custom[0].name, "Company OIDC");
        assert!(custom[0].sign_in_ready);
        let custom_pending = studio.begin_sign_in("company-oidc").unwrap();
        assert!(custom_pending.verification_uri.starts_with("https://id.example.test/oauth/authorize?"));

        // Built-in openrouter cannot be overwritten via console save.
        let fixed = studio.save_app(&ui::StudioOAuthApp {
            provider: "openrouter".into(),
            label: None,
            flow: None,
            client_id: "x".into(),
            scopes: Vec::new(),
            authorize_url: None,
            device_authorization_url: None,
            token_url: None,
            api_base: None,
            redirect_uri: None,
            resource: None,
        });
        assert_eq!(fixed.unwrap_err().code(), "oauth_built_in_provider_is_fixed");

        // Shared bridge: UiOAuth immediately sees both ChatGPT and company-oidc too.
        let ui_oauth = UiOAuth::from_bridge(shared);
        let listed = spud_console::bridges::OAuthUiBridge::providers(&ui_oauth);
        assert!(listed.iter().any(|p| p.id == "chatgpt"));
        assert!(listed.iter().any(|p| p.id == "company-oidc"));
    }
}
