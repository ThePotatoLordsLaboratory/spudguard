//! The models and the layers of the AI review, changed from the console (`[console_changes]` of
//! the site file): which model fills each of the three places, whether the models are asked at
//! all, and the two layers of `[ai_layers]`.
//!
//! [`crate::console_changes`] takes the requests in, keeps them and puts them back when the
//! manager is not healthy afterwards; this module decides the ones that need an admin unlock
//! ([`decide_admin`]), builds what they ask for ([`Choice`]) and says what is in force
//! ([`snapshot`], the `model_control` object of `settings.json`).
//!
//! **Off unless the site file says so.** `allow_model_changes`, `allow_ai_layer_toggles` and
//! `allow_external_models` are all off when absent, and a key is only read from
//! `model_keys_dir`. A request is refused unless it carries the admin unlock it was made under.
//!
//! **Less power, never more.** A model named by its address only gives advice. A profile of the
//! models file that did not pass this site's own check only gives advice. Neither can close a
//! case, put an action on the table or agree to one; the closing step, the action step, the
//! firewall and `spud-execd` read nothing from here.
//!
//! **A key is never said.** A request names a key by its SHA-256; the key is read from the
//! owner-only file of that digest when the model is put in place and must have it. The file of
//! a model that was replaced stays until the change is settled, so the change can be put back
//! ([`prune_keys`]).
//!
//! **Fails closed.** A model that cannot be put in place is a fault of its line, as at start: no
//! call is made, the manager is not healthy, and the change is put back.
use crate::{
    Error, Result,
    console_changes::{Changes, Overlay},
    live_action::ActionLine,
    live_front::FrontLine,
    live_review::{ReviewConfig, Reviewer},
    runtime::Manager,
    site::SiteConfig,
};
use spud_ai::inference::http;
use spud_ai::oauth::{OAuthProvidersConfig, OAuthTokenStore};
use spud_ai::profiles::{Config, PromptFormat, Role, Transport};
use spud_console::changes::{ChainedChange, LINE1_GUARD, MODELS_PAUSED, PLAYBOOKS};
use spud_console::model_control::{CustomModel, Last, ModelControl, OAuthModel, Profile, Selection, SignedInProvider, Slot, SlotNow, Switch, Takes};
use std::path::Path;
use std::sync::Arc;

/// Why no model is asked while the owner has them paused.
pub(crate) const PAUSED: &str = "ai_paused";
/// Why no call starts while another model is about to take a place.
pub(crate) const SWITCHING: &str = "model_switching";
/// How long until a model whose server's name was not found is looked for again, seconds.
const RETRY_SECONDS: f64 = 300.0;
/// How long the models file and the receipts are believed before they are read again, seconds.
const PROFILES_SECONDS: f64 = 300.0;
/// Most profiles listed for the console.
const MAX_PROFILES: usize = 64;
/// The selection of a site that chose nothing from the console.
static SITE: Selection = Selection::Default;

/// What is to fill a place, and the directory its key/OAuth tokens are kept in.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Choice<'a> {
    pub selection: &'a Selection,
    pub keys_dir: Option<&'a Path>,
    pub oauth_providers_file: Option<&'a Path>,
}

impl Choice<'static> {
    /// What the site's own files say.
    pub const SITE: Choice<'static> = Choice { selection: &SITE, keys_dir: None, oauth_providers_file: None };
}

impl Choice<'_> {
    /// A digest of the choice, in place of a profile's: a model's answers are told from
    /// another's by it.
    pub fn digest(&self) -> String {
        spud_proto::digest::sha256_hex(self.selection.code().as_bytes()).as_str().to_owned()
    }

    /// The model named by its address, its endpoint checked and pinned and its key read.
    pub fn target(&self, slot: Slot, custom: &CustomModel) -> Result<http::CustomModel> {
        let endpoint = http::endpoint_for_custom(&custom.endpoint, custom.allow_external, custom.plain_http)?;
        let key = match &custom.key_sha256 {
            None => None,
            Some(digest) => {
                let dir = self.keys_dir.ok_or(Error::new("model_keys_off"))?;
                Some(spud_console::admin::read_model_key(dir, slot, digest).map_err(|e| Error::new(e.code()))?)
            }
        };
        Ok(http::CustomModel { endpoint, model: custom.model.clone(), key })
    }

    /// A model backed by a signed-in OAuth provider from `oauth_providers_file` +
    /// `keys_dir/oauth-apps.toml` and tokens in `OAuthTokenStore`. Advice only.
    pub fn oauth_target(&self, oauth: &OAuthModel) -> Result<(http::OAuthChatTarget, rustls::RootCertStore)> {
        let dir = self.keys_dir.ok_or(Error::new("model_keys_off"))?;
        let merged = OAuthProvidersConfig::load_merged(self.oauth_providers_file, Some(dir))?;
        let catalog = merged.catalog()?;
        let provider = catalog
            .into_iter()
            .find(|p| p.id() == oauth.provider && p.is_ready() && p.api_base().is_some())
            .ok_or(Error::new("oauth_not_configured"))?;
        let store = Arc::new(OAuthTokenStore::open(dir)?);
        if store.load(provider.id())?.is_none() {
            return Err(Error::new("oauth_not_signed_in"));
        }
        let roots = http::custom::system_roots()?;
        Ok((http::OAuthChatTarget { provider, store, model: oauth.model.clone() }, roots))
    }
}

/// Every OAuth provider currently configured, ready, and holding tokens on this manager.
pub(crate) fn signed_in_providers(site: &SiteConfig) -> Vec<SignedInProvider> {
    let section = site.console_changes();
    if !section.allow_external_models {
        return Vec::new();
    }
    let Some(dir) = section.model_keys_dir.as_deref() else { return Vec::new() };
    let Ok(merged) = OAuthProvidersConfig::load_merged(section.oauth_providers_file.as_deref(), Some(dir)) else { return Vec::new() };
    let Ok(catalog) = merged.catalog() else { return Vec::new() };
    let Ok(store) = OAuthTokenStore::open(dir) else { return Vec::new() };
    catalog
        .into_iter()
        .filter(|p| p.is_ready() && p.api_base().is_some() && store.load(p.id()).ok().flatten().is_some())
        .take(32)
        .map(|p| SignedInProvider { id: p.id().to_owned(), label: p.label().to_owned() })
        .collect()
}

fn oauth_endpoint(site: &SiteConfig, provider_id: &str) -> Option<String> {
    let section = site.console_changes();
    let merged = OAuthProvidersConfig::load_merged(section.oauth_providers_file.as_deref(), section.model_keys_dir.as_deref()).ok()?;
    let catalog = merged.catalog().ok()?;
    catalog.into_iter().find(|p| p.id() == provider_id).and_then(|p| p.api_base().map(str::to_owned))
}

/// The models file, with the profile a selection names as the only one of its role.
pub(crate) fn models_with(config: &ReviewConfig, role: Role, selection: &Selection) -> Result<Config> {
    let models = Config::load(&config.models)?;
    match selection {
        Selection::Profile(id) => models.with_only(role, id).ok_or(Error::new("profile_not_usable")),
        _ => Ok(models),
    }
}

/// The profile a site's own choice means when its models file lists several for a role, as a
/// site whose console may choose between them does: the first listed. Without
/// `allow_model_changes`, or with one listed, the choice as it is (and several are a fault, as
/// before).
pub(crate) fn resolved(site: &SiteConfig, config: &ReviewConfig, slot: Slot, selection: &Selection) -> Selection {
    if *selection != Selection::Default || !site.console_changes().allow_model_changes {
        return selection.clone();
    }
    let Ok(models) = Config::load(&config.models) else { return Selection::Default };
    match models.fallback.get(&role(slot)).map(Vec::as_slice) {
        Some([first, _, ..]) => Selection::Profile(first.clone()),
        _ => Selection::Default,
    }
}

fn role(slot: Slot) -> Role {
    match slot {
        Slot::Front => Role::Screen,
        Slot::Second => Role::Investigate,
        Slot::Big => Role::ActionReview,
    }
}

/// Whether the profile `id` of the models file may fill a place: its role, the form it answers
/// in, and a way to reach it.
fn usable(models: &Config, gate: bool, slot: Slot, id: &str) -> bool {
    let Some(only) = models.with_only(role(slot), id) else { return false };
    let Some(profile) = only.profile(id) else { return false };
    let reached = match profile.transport {
        Transport::SshGate => gate,
        Transport::Http => slot != Slot::Front,
    };
    reached
        && match slot {
            Slot::Front => crate::live_front::screen_profile(&only).is_ok(),
            Slot::Second => profile.prompt_format == PromptFormat::Chat,
            Slot::Big => only.action_review_profile().is_ok(),
        }
}

/// Whether the site has a place at all, for a model of the manager's own.
pub(crate) fn has_slot(site: &SiteConfig, slot: Slot) -> bool {
    let review = site.review();
    match slot {
        Slot::Front => review.front.is_some(),
        Slot::Second => review.max_per_hour > 0,
        Slot::Big => review.max_per_hour > 0 && review.action.as_ref().is_some_and(|a| !a.door_driven()),
    }
}

/// Whether the site has what a switch switches.
fn has_switch(site: &SiteConfig, setting: &str) -> bool {
    match setting {
        MODELS_PAUSED => Slot::ALL.into_iter().any(|s| has_slot(site, s)),
        LINE1_GUARD => has_slot(site, Slot::Front),
        PLAYBOOKS => has_slot(site, Slot::Second),
        _ => false,
    }
}

/// What the site file lets the console change.
fn takes(site: &SiteConfig) -> Takes {
    let section = site.console_changes();
    Takes {
        model_changes: section.allow_model_changes,
        layer_toggles: section.allow_ai_layer_toggles,
        external_models: section.allow_external_models,
        model_keys: section.model_keys_dir.is_some(),
    }
}

/// A switch as it is in force.
pub(crate) fn switch(site: &SiteConfig, overlay: &Overlay, setting: &str) -> bool {
    match setting {
        MODELS_PAUSED => overlay.models_paused.unwrap_or(false),
        LINE1_GUARD => overlay.enable_hybrid_line1_guard.unwrap_or(site.ai_layers().enable_hybrid_line1_guard),
        PLAYBOOKS => overlay.enable_scenario_playbooks_shadow.unwrap_or(site.ai_layers().enable_scenario_playbooks_shadow),
        _ => false,
    }
}

/// The selection in force for a place.
pub(crate) fn selection(overlay: &Overlay, slot: Slot) -> Selection {
    let code = match slot {
        Slot::Front => &overlay.front_model,
        Slot::Second => &overlay.second_model,
        Slot::Big => &overlay.big_model,
    };
    code.as_deref().and_then(Selection::parse).unwrap_or_default()
}

/// The code in force of a setting that needs an admin unlock.
fn current(site: &SiteConfig, overlay: &Overlay, setting: &str) -> String {
    match Slot::of_selection(setting) {
        Some(slot) => selection(overlay, slot).code(),
        None if switch(site, overlay, setting) => "on".to_owned(),
        None => "off".to_owned(),
    }
}

/// What an overlay says of the models and layers as far as the site allows it, put into `out`;
/// the keys left out are named.
pub(crate) fn within_site(site: &SiteConfig, overlay: &Overlay, out: &mut Overlay, ignored: &mut Vec<&'static str>) {
    let takes = takes(site);
    if let Some(paused) = overlay.models_paused {
        if takes.model_changes { out.models_paused = Some(paused) } else { ignored.push("models_paused") }
    }
    if let Some(on) = overlay.enable_hybrid_line1_guard {
        let kept = takes.layer_toggles && has_switch(site, LINE1_GUARD);
        if kept { out.enable_hybrid_line1_guard = Some(on) } else { ignored.push("enable_hybrid_line1_guard") }
    }
    if let Some(on) = overlay.enable_scenario_playbooks_shadow {
        let kept = takes.layer_toggles && has_switch(site, PLAYBOOKS);
        if kept { out.enable_scenario_playbooks_shadow = Some(on) } else { ignored.push("enable_scenario_playbooks_shadow") }
    }
    for (slot, code, name) in [
        (Slot::Front, &overlay.front_model, "front_model"),
        (Slot::Second, &overlay.second_model, "second_model"),
        (Slot::Big, &overlay.big_model, "big_model"),
    ] {
        let Some(code) = code else { continue };
        let allowed = takes.model_changes
            && has_slot(site, slot)
            && match Selection::parse(code) {
                None => false,
                Some(Selection::Custom(c)) => {
                    (takes.external_models || !c.allow_external) && (takes.model_keys || c.key_sha256.is_none())
                }
                Some(Selection::OAuth(_)) => takes.external_models && takes.model_keys,
                Some(_) => true,
            };
        if !allowed {
            ignored.push(name);
            continue;
        }
        match slot {
            Slot::Front => out.front_model = Some(code.clone()),
            Slot::Second => out.second_model = Some(code.clone()),
            Slot::Big => out.big_model = Some(code.clone()),
        }
    }
}

/// A request that needs an admin unlock, checked against the site and what is in force: the
/// candidate overlay, or why not. Everything the change needs is checked here, before anything
/// is written: the unlock the request carries, the site's own switch for it, the value in force,
/// and for a model its profile, or its address, its key file and the key's digest.
pub(crate) fn decide_admin(
    site: &SiteConfig,
    config: Option<&ReviewConfig>,
    overlay: &Overlay,
    request: &ChainedChange,
    now: f64,
    revoked: bool,
) -> std::result::Result<Overlay, &'static str> {
    let setting = request.setting.as_str();
    if !request.admin_auth.as_ref().is_some_and(|a| a.held_at(request.at)) {
        return Err("admin_unlock_required");
    }
    // Still held, fresh and not revoked as it is taken (`now`): the shared check.
    super::admin_check(request, revoked, now)?;
    let takes = takes(site);
    let (slot, switchable) = (Slot::of_selection(setting), [MODELS_PAUSED, LINE1_GUARD, PLAYBOOKS].contains(&setting));
    let (allowed, why, there) = match slot {
        Some(slot) => (takes.model_changes, "model_changes_off", has_slot(site, slot)),
        None if setting == MODELS_PAUSED => (takes.model_changes, "model_changes_off", has_switch(site, setting)),
        None if switchable => (takes.layer_toggles, "layer_toggles_off", has_switch(site, setting)),
        None => return Err("not_allowed"),
    };
    if !allowed {
        return Err(why);
    }
    if !there {
        return Err("not_on");
    }
    let current = current(site, overlay, setting);
    if request.old_value != current || request.new_value == current {
        return Err("stale");
    }
    let mut candidate = overlay.clone();
    match slot {
        None => {
            let on = match request.new_value.as_str() {
                "on" => true,
                "off" => false,
                _ => return Err("invalid"),
            };
            match setting {
                MODELS_PAUSED => candidate.models_paused = on.then_some(true),
                LINE1_GUARD => candidate.enable_hybrid_line1_guard = Some(on),
                _ => candidate.enable_scenario_playbooks_shadow = Some(on),
            }
        }
        Some(slot) => {
            let chosen = Selection::parse(&request.new_value).ok_or("invalid")?;
            check(site, config, takes, slot, &chosen)?;
            let code = (chosen != Selection::Default).then(|| chosen.code());
            match slot {
                Slot::Front => candidate.front_model = code,
                Slot::Second => candidate.second_model = code,
                Slot::Big => candidate.big_model = code,
            }
        }
    }
    Ok(candidate)
}

/// Whether a model may fill a place, or why not.
fn check(site: &SiteConfig, config: Option<&ReviewConfig>, takes: Takes, slot: Slot, chosen: &Selection) -> std::result::Result<(), &'static str> {
    match chosen {
        Selection::Default => Ok(()),
        Selection::Profile(id) => {
            let config = config.ok_or("profile_not_usable")?;
            let models = Config::load(&config.models).map_err(|_| "profile_not_usable")?;
            if usable(&models, config.ssh_gate.is_some(), slot, id) { Ok(()) } else { Err("profile_not_usable") }
        }
        Selection::Custom(custom) => {
            if custom.allow_external && !takes.external_models {
                return Err("external_models_off");
            }
            if custom.key_sha256.is_some() && !takes.model_keys {
                return Err("model_keys_off");
            }
            let choice = Choice {
                selection: chosen,
                keys_dir: site.console_changes().model_keys_dir.as_deref(),
                oauth_providers_file: site.console_changes().oauth_providers_file.as_deref(),
            };
            let target = choice.target(slot, custom).map_err(|e| match e.code() {
                "model_key_mismatch" | "model_key_unreadable" => "key_mismatch",
                _ => "endpoint_refused",
            })?;
            // As it will be made: its name, its key and the link it would go over.
            http::LocalModel::from_custom(target, "custom-check", 30).map(|_| ()).map_err(|_| "endpoint_refused")
        }
        Selection::OAuth(oauth) => {
            if !takes.external_models {
                return Err("external_models_off");
            }
            if !takes.model_keys {
                return Err("model_keys_off");
            }
            let choice = Choice {
                selection: chosen,
                keys_dir: site.console_changes().model_keys_dir.as_deref(),
                oauth_providers_file: site.console_changes().oauth_providers_file.as_deref(),
            };
            let (target, roots) = choice.oauth_target(oauth).map_err(|e| match e.code() {
                "oauth_not_signed_in" => "oauth_not_signed_in",
                "oauth_not_configured" => "oauth_not_configured",
                _ => "endpoint_refused",
            })?;
            http::LocalModel::from_oauth(target, roots, "oauth-check", 30).map(|_| ()).map_err(|_| "endpoint_refused")
        }
    }
}

/// Remove the key files that none of these overlays names ([`spud_console::admin::prune_model_keys`]).
pub(crate) fn prune_keys(dir: &Path, overlays: &[&Overlay]) -> Result<spud_console::admin::Pruned> {
    let named: Vec<(Slot, Vec<String>)> = Slot::ALL
        .into_iter()
        .map(|slot| {
            let digests = overlays.iter().filter_map(|o| match selection(o, slot) {
                Selection::Custom(c) => c.key_sha256,
                _ => None,
            });
            (slot, digests.collect())
        })
        .collect();
    spud_console::admin::prune_model_keys(dir, &named, std::time::SystemTime::now()).map_err(|e| Error::new(e.code()))
}

/// Which model fills each place now, and what the models file offers the console.
#[derive(Debug, Default)]
pub(crate) struct Places {
    in_use: [Selection; 3],
    retry_at: [f64; 3],
    profiles: Vec<Profile>,
    file: Option<Config>,
    read_at: Option<f64>,
}

impl Places {
    fn index(slot: Slot) -> usize {
        match slot {
            Slot::Front => 0,
            Slot::Second => 1,
            Slot::Big => 2,
        }
    }

    /// The selection a place was opened with.
    pub fn in_use(&self, slot: Slot) -> Selection {
        self.in_use.get(Self::index(slot)).cloned().unwrap_or_default()
    }

    /// A place was opened with this selection.
    pub fn opened(&mut self, slot: Slot, selection: Selection, now: f64) {
        let i = Self::index(slot);
        if let (Some(place), Some(at)) = (self.in_use.get_mut(i), self.retry_at.get_mut(i)) {
            *place = selection;
            *at = now + RETRY_SECONDS;
        }
    }

    /// Whether a place that did not open may be tried again: only where a server's name was not
    /// found, or could not be looked for, which may pass.
    pub fn retry(&self, slot: Slot, fault: Option<(&'static str, Option<&'static str>)>, now: f64) -> bool {
        fault.is_some_and(|(_, detail)| matches!(detail, Some("model_endpoint_not_found" | "model_lookup_busy")))
            && self.retry_at.get(Self::index(slot)).is_some_and(|at| now >= *at)
    }

    /// Read the models file and the receipts again when it is time.
    pub fn refresh(&mut self, site: &SiteConfig, config: Option<&ReviewConfig>, manager: &Manager, now: f64) {
        if self.read_at.is_some_and(|at| (0.0..PROFILES_SECONDS).contains(&(now - at))) {
            return;
        }
        self.read_at = Some(now);
        self.profiles.clear();
        self.file = None;
        let Some(config) = config else { return };
        let Ok(models) = Config::load(&config.models) else { return };
        for p in models.profiles.iter().filter(|p| spud_console::model_control::is_profile_id(&p.id)).take(MAX_PROFILES) {
            let slots: Vec<Slot> = Slot::ALL.into_iter().filter(|s| usable(&models, config.ssh_gate.is_some(), *s, &p.id)).collect();
            let qualified =
                slots.contains(&Slot::Second) && Reviewer::holds(site, config, manager, &Selection::Profile(p.id.clone())).unwrap_or(false);
            if !slots.is_empty() {
                self.profiles.push(Profile { id: p.id.clone(), slots, qualified });
            }
        }
        self.file = Some(models);
    }

    /// The model a selection means for a place, and where it is.
    fn model(&self, slot: Slot, selection: &Selection) -> (Option<String>, Option<String>) {
        let id = match selection {
            Selection::Custom(c) => return (Some(c.model.clone()), Some(c.endpoint.clone())),
            Selection::OAuth(o) => return (Some(o.model.clone()), None),
            Selection::Profile(id) => id.clone(),
            Selection::Default => match self.file.as_ref().and_then(|f| f.fallback.get(&role(slot))).map(Vec::as_slice) {
                // The only one, or the first of several ([`resolved`]).
                Some([first, ..]) => first.clone(),
                _ => return (None, None),
            },
        };
        let endpoint = self
            .file
            .as_ref()
            .and_then(|f| f.profile(&id))
            .filter(|p| p.transport == Transport::Http)
            .and_then(|p| p.endpoint.clone())
            .filter(|e| spud_console::model_control::is_endpoint_shape(e));
        (Some(id), endpoint)
    }
}

/// The three lines as they run.
pub(crate) struct Lines<'a> {
    pub reviewer: &'a Reviewer,
    pub front: Option<&'a FrontLine>,
    pub action: Option<&'a ActionLine>,
}

impl Lines<'_> {
    /// What a place's answers are now.
    fn mode(&self, slot: Slot, selection: &Selection) -> &'static str {
        let trial = if *selection == Selection::Default { "trial" } else { "advice" };
        match slot {
            Slot::Second if !self.reviewer.active() => "off",
            Slot::Second if self.reviewer.settings().advice() => "advice",
            Slot::Second => "qualified",
            Slot::Front => self.front.filter(|f| f.fault().is_none()).map_or("off", |_| trial),
            Slot::Big => self.action.filter(|a| a.fault().is_none()).map_or("off", |_| trial),
        }
    }
}

/// What the manager says of its models and layers in `settings.json`, for the console to offer.
pub(crate) fn snapshot(site: &SiteConfig, changes: &Changes, manager: &Manager, places: &Places, lines: &Lines<'_>) -> ModelControl {
    let overlay = changes.overlay();
    let newest = |setting: &str| {
        changes.newest(manager, setting).map(|l| Last {
            seq: l.seq,
            asked_at: l.asked_at,
            decided_at: l.decided_at,
            from: l.from,
            to: l.to,
            outcome: l.outcome,
        })
    };
    let shown = |setting: &str| Switch {
        on: switch(site, overlay, setting),
        available: has_switch(site, setting),
        last: newest(setting),
    };
    let (second, front) = crate::console_changes::budgets(site, overlay);
    let keys_dir = site.console_changes().model_keys_dir.as_deref();
    let slots = Slot::ALL
        .into_iter()
        .map(|slot| {
            let chosen = selection(overlay, slot);
            let available = has_slot(site, slot);
            let (model, endpoint) = if available {
                let (m, e) = places.model(slot, &chosen);
                let e = e.or_else(|| match &chosen {
                    Selection::OAuth(o) => oauth_endpoint(site, &o.provider),
                    _ => None,
                });
                (m, e)
            } else {
                (None, None)
            };
            let digest = match &chosen {
                Selection::Custom(c) => c.key_sha256.as_deref(),
                _ => None,
            };
            let kept = keys_dir.zip(digest).is_some_and(|(dir, digest)| spud_console::admin::has_model_key(dir, slot, digest));
            SlotNow {
                slot,
                available,
                selection: chosen.code(),
                mode: if available { lines.mode(slot, &chosen) } else { "off" }.to_owned(),
                model,
                endpoint,
                per_hour: match slot {
                    Slot::Front => front,
                    Slot::Second => second,
                    Slot::Big => second.filter(|_| available).map(|n| overlay.big_max_per_hour.unwrap_or(n)),
                },
                key_set: kept,
                key_sha256_prefix: digest.filter(|_| kept).map(|d| d.chars().take(8).collect()),
                last: newest(slot.selection()),
            }
        })
        .collect();
    ModelControl {
        takes: takes(site),
        paused: shown(MODELS_PAUSED),
        line1_guard: shown(LINE1_GUARD),
        playbooks: shown(PLAYBOOKS),
        profiles: places.profiles.clone(),
        slots,
        oauth_providers: signed_in_providers(site),
    }
}
