//! The provider studio on the AI and models page (Wave 26C): every provider of the manager's
//! catalog as a tile in four sections, and for the one chosen a drawer with what it takes to
//! connect it: an account sign-in (device code, or PKCE with the returned address pasted here),
//! the owner's own OAuth app as a ready-to-paste settings block, a key check, the models it
//! lists, Vercel's teams and the reasoning effort it will honour.
//!
//! Choosing a tile is a plain link (`/models?provider=<id>#provider-drawer`); every press that
//! reaches a provider is a form that needs the admin unlock, and goes through the bridge the
//! program that runs the console supplied ([`crate::bridges::ProviderStudioUiBridge`]). No token,
//! verifier, code or key is drawn: a key typed for a check is sent once and is never drawn back.
//! What a provider names (an account, a model id, a team) is text, cut and escaped.

use maud::{Markup, html};

use super::desk::{Desk, Draw, Field};
use super::provider_emblems::provider_emblem;
use super::{badge, line_mark, notice, safe_text};
use crate::bridges::{OAuthPoll, ProviderGroup, ProviderTile, StudioModels, StudioTeam, StudioVerify, is_effort, is_provider_id};
use crate::logic::Tone;

/// Where the studio is.
pub const STUDIO_ANCHOR: &str = "/models#provider-studio";
/// The id of the tile of the owner's own OAuth or OIDC provider (`oauth-providers.toml`).
pub const CUSTOM_OAUTH: &str = "custom-oauth";
/// Tiles drawn per section, at most.
const MAX_TILES: usize = 48;
/// The longest client id taken for the settings block.
pub const MAX_CLIENT_ID: usize = 128;
/// The longest scope list taken for the settings block.
pub const MAX_SCOPES: usize = 256;
/// The longest address pasted back from a PKCE sign-in.
pub const MAX_PASTED: usize = 4096;
/// The longest key typed for a check.
pub const MAX_KEY: usize = 512;

/// What `/models`' query chooses: a provider, a reasoning effort, and the owner's OAuth app
/// for the settings block. Whatever is not one of these, or not of its shape, is left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StudioQuery {
    /// The provider whose drawer is open.
    pub provider: Option<String>,
    /// The effort asked for.
    pub effort: Option<String>,
    /// The owner's OAuth client id (public, never a secret).
    pub client_id: Option<String>,
    /// The scopes, space-separated.
    pub scopes: Option<String>,
}

/// A client id or scope list as the settings block takes it: printable ASCII with no quote,
/// backslash or space (a scope list may hold single spaces between scopes).
fn is_public_value(v: &str, max: usize, spaces: bool) -> bool {
    !v.is_empty()
        && v.len() <= max
        && v.bytes().all(|b| (b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\' | b'<' | b'>' | b'`')) || (spaces && b == b' '))
        && !v.starts_with(' ')
        && !v.ends_with(' ')
        && !v.contains("  ")
}

impl StudioQuery {
    /// Read `/models`' query leniently: a key it does not know is ignored, a value of the wrong
    /// shape is dropped.
    pub fn parse(query: Option<&str>) -> Self {
        let params = crate::api::parse_query(query.unwrap_or("")).unwrap_or_default();
        let get = |k: &str| crate::api::param(&params, k).map(str::to_owned);
        StudioQuery {
            provider: get("provider").filter(|p| is_provider_id(p)),
            effort: get("effort").filter(|e| is_effort(e)),
            client_id: get("client_id").filter(|c| is_public_value(c, MAX_CLIENT_ID, false)),
            scopes: get("scopes").filter(|s| is_public_value(s, MAX_SCOPES, true)),
        }
    }
}

/// What the studio is drawn from.
#[derive(Clone, Copy, Debug)]
pub struct StudioCard<'a> {
    /// Who looks.
    pub desk: Desk<'a>,
    /// The providers; `None` when the manager offers no studio to the console.
    pub tiles: Option<&'a [ProviderTile]>,
    /// What the query chose.
    pub query: &'a StudioQuery,
    /// The effort a request would carry to the chosen provider, as the bridge clamped it.
    pub clamped: Option<&'a str>,
}

/// A tile's one status word, with its tone.
fn state(t: &ProviderTile) -> (Tone, &'static str) {
    if t.pending.is_some() {
        (Tone::Warn, "Sign-in under way")
    } else if t.connected {
        (Tone::Ok, "Connected")
    } else if t.methods.signs_in() && t.sign_in_ready {
        (Tone::Info, "Ready to sign in")
    } else if t.methods.signs_in() && !t.methods.api_key {
        (Tone::Info, "Sign in")
    } else if t.group == ProviderGroup::LocalServer {
        (Tone::Info, "Address")
    } else {
        (Tone::Info, "Key")
    }
}

/// The ways a provider connects, as short words.
fn methods(t: &ProviderTile) -> Vec<&'static str> {
    let m = t.methods;
    let mut out = Vec::new();
    if m.device_code {
        out.push("Device code");
    }
    if m.pkce {
        out.push("Browser (PKCE)");
    }
    if m.api_key {
        out.push(if t.group == ProviderGroup::LocalServer { "Optional key" } else { "API key" });
    }
    if m.local_url {
        out.push("Server address");
    }
    if m.service_account {
        out.push("Service account");
    }
    out
}

fn tile_href(id: &str) -> String {
    format!("/models?provider={id}#provider-drawer")
}

fn tile(t: &ProviderTile, chosen: bool) -> Markup {
    let (tone, word) = state(t);
    html! {
        li {
            a.ptile href=(tile_href(&t.id)) aria-current=[chosen.then_some("true")] {
                (provider_emblem(&t.id))
                span.ptile-name { (safe_text(&t.name, 48)) }
                span.ptile-state { (badge(tone, word)) }
                span.ptile-methods { (methods(t).join(" \u{b7} ")) }
                @if t.leaves_local_network { span.ptile-out { "Leaves your network" } } @else { span.ptile-out.ptile-in { "Stays on your network" } }
            }
        }
    }
}

/// The studio card: four sections of tiles, then the drawer of the provider chosen.
pub fn studio_card(c: &StudioCard<'_>) -> Markup {
    let chosen = c.query.provider.as_deref();
    html! {
        section.card.studio id="provider-studio" aria-labelledby="provider-studio-h" tabindex="-1" {
            div.ch {
                h2 id="provider-studio-h" { "Model providers" }
                span.status.tone-info { "Tokens and keys stay with the manager" }
            }
            p { "Every provider the manager can ask, by how it connects. Choose one to sign in, check a key or a server, and see the models it lists. A model here only ever gives advice." }
            @match c.tiles {
                None => p.small { (line_mark(Tone::Info)) "This manager does not offer its model providers to the console." },
                Some(tiles) => {
                    (c.desk.admin_note(STUDIO_ANCHOR))
                    @let tiles: Vec<&ProviderTile> = tiles.iter().filter(|t| is_provider_id(&t.id) && t.id != CUSTOM_OAUTH).collect();
                    p.small.studio-count { (tiles.len()) " providers \u{b7} " (tiles.iter().filter(|t| t.connected).count()) " connected" }
                    @for g in ProviderGroup::ALL {
                        @let mine: Vec<&&ProviderTile> = tiles.iter().filter(|t| t.group == g).take(MAX_TILES).collect();
                        section.studio-group aria-labelledby=(format!("{}-h", g.id())) {
                            h3 id=(format!("{}-h", g.id())) { (g.title()) " " span.count { "(" (mine.len()) ")" } }
                            ul.ptiles {
                                @for t in &mine { (tile(t, chosen == Some(t.id.as_str()))) }
                                @if g == ProviderGroup::AccountSignIn {
                                    li {
                                        a.ptile href=(tile_href(CUSTOM_OAUTH)) aria-current=[(chosen == Some(CUSTOM_OAUTH)).then_some("true")] {
                                            (provider_emblem(CUSTOM_OAUTH))
                                            span.ptile-name { "Custom OAuth / OIDC" }
                                            span.ptile-state { (badge(Tone::Info, "Your own app")) }
                                            span.ptile-methods { "Device code \u{b7} Browser (PKCE)" }
                                            span.ptile-out { "Leaves your network" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    @if chosen == Some(CUSTOM_OAUTH) {
                        (custom_drawer(c))
                    } @else if let Some(t) = chosen.and_then(|id| tiles.iter().find(|t| t.id == id)) {
                        (drawer(c, t))
                    } @else if chosen.is_some() {
                        p.small id="provider-drawer" { (line_mark(Tone::Info)) "That provider is not one this manager knows." }
                    }
                }
            }
        }
    }
}

/// The settings block for the owner's OAuth app, ready to paste into `oauth-providers.toml`.
/// Only the client id and scopes come from the query; every other line names where the owner's
/// own value goes. No secret is ever part of it: a client secret is never asked for.
pub fn oauth_block(id: &str, flow: &str, q: &StudioQuery) -> String {
    let client = q.client_id.as_deref().unwrap_or("YOUR-CLIENT-ID");
    let mut block = format!("[[providers]]\nid = \"{id}\"\nclient_id = \"{client}\"\n");
    if flow == "device" {
        block.push_str("device_authorization_url = \"DEVICE-AUTHORIZATION-ENDPOINT\"\ntoken_url = \"TOKEN-ENDPOINT\"\n");
    } else {
        block.push_str("authorize_url = \"AUTHORIZATION-ENDPOINT\"\ntoken_url = \"TOKEN-ENDPOINT\"\n");
    }
    if let Some(scopes) = &q.scopes {
        let list: Vec<String> = scopes.split(' ').map(|s| format!("\"{s}\"")).collect();
        block.push_str(&format!("scopes = [{}]\n", list.join(", ")));
    }
    block.push_str("api_base = \"API-BASE-ENDPOINT\"\n");
    block
}

/// The fold with the owner's own OAuth app: a GET form for the public client id and scopes, and
/// the block it makes. It writes nothing anywhere: the owner pastes the block into the manager's
/// `oauth-providers.toml` themselves.
fn oauth_app(id: &str, flow: &str, c: &StudioCard<'_>, open: bool) -> Markup {
    let back = format!("/models?provider={}", if id == "openrouter_pkce" { "openrouter" } else { id });
    html! {
        details.fold.oauth-app open[open || c.query.client_id.is_some()] {
            summary { "OAuth app settings (optional)" }
            div.fold-body {
                p.small { "A sign-in uses an OAuth app registered at the provider by you: its client id is public, and no client secret is ever asked for or kept here. Type the id to make the block, then paste it into the manager's " code { "oauth-providers.toml" } " after replacing the endpoint placeholders with the provider’s full HTTPS addresses." }
                form.studio-get method="get" action="/models#provider-drawer" {
                    input type="hidden" name="provider" value=(back.trim_start_matches("/models?provider="));
                    div.fields {
                        div {
                            label for=(format!("{id}-client")) { "Client id" }
                            input id=(format!("{id}-client")) type="text" name="client_id" maxlength=(MAX_CLIENT_ID) value=[c.query.client_id.as_deref()] autocomplete="off" autocapitalize="none" spellcheck="false";
                        }
                        div {
                            label for=(format!("{id}-scopes")) { "Scopes (optional)" }
                            input id=(format!("{id}-scopes")) type="text" name="scopes" maxlength=(MAX_SCOPES) value=[c.query.scopes.as_deref()] autocomplete="off" autocapitalize="none" spellcheck="false";
                        }
                    }
                    button.button type="submit" { "Make the settings block" }
                }
                pre.oauth-block { code { (oauth_block(id, flow, c.query)) } }
            }
        }
    }
}

/// A provider's fields besides its key, as inputs (a choice is a set of radio buttons, never a
/// drop-down).
fn key_fields(d: Draw<'_>, t: &ProviderTile) -> Markup {
    html! {
        @for f in t.fields.iter().filter(|f| crate::validate::is_code(&f.name)).take(4) {
            @let id = format!("{}-{}", t.id, f.name);
            @if f.options.is_empty() {
                (d.field(&{ let mut x = Field::text(&id, &f.name, &f.label, 512); if f.required { x = x.required(); } x }))
            } @else {
                fieldset.choices {
                    legend { (safe_text(&f.label, 64)) }
                    @for (i, o) in f.options.iter().take(8).enumerate() {
                        @match d {
                            Draw::Form(_) => label.choice { input type="radio" name=(f.name) value=(o) checked[i == 0] required[f.required]; (safe_text(o, 64)) },
                            Draw::Preview => p.preview-field { (safe_text(o, 64)) },
                        }
                    }
                }
            }
        }
    }
}

fn models_list(m: &StudioModels) -> Markup {
    html! {
        div.studio-models {
            p.small {
                (m.total) " models listed"
                @if m.stale { " \u{b7} " (badge(Tone::Warn, "Older than five minutes")) }
            }
            @if !m.ids.is_empty() {
                ul.model-ids { @for id in m.ids.iter().take(crate::bridges::MAX_STUDIO_MODELS) { li { code { (safe_text(id, 96)) } } } }
            }
            @if m.total > m.ids.len() { p.fine { "And " (m.total - m.ids.len().min(m.total)) " more." } }
        }
    }
}

fn efforts(c: &StudioCard<'_>, t: &ProviderTile) -> Markup {
    let wanted = c.query.effort.as_deref().unwrap_or("default");
    html! {
        div.effort {
            p.picker-label id=(format!("{}-effort", t.id)) { "Reasoning effort" }
            ul.pills aria-labelledby=(format!("{}-effort", t.id)) {
                @for e in ["default", "low", "medium", "high"] {
                    li {
                        @if e == wanted { span.pill.current aria-current="true" { (e) } }
                        @else { a.pill href=(format!("/models?provider={}&effort={e}#provider-drawer", t.id)) { (e) } }
                    }
                }
            }
            @if let Some(clamped) = c.clamped.filter(|x| is_effort(x)) {
                p.small {
                    @if clamped == wanted { "A request asking for " strong { (wanted) } " carries it as it is." }
                    @else { "A request asking for " strong { (wanted) } " carries " strong { (clamped) } ": the highest effort this provider takes that is not above it." }
                }
            }
            p.fine { "It takes: " (t.efforts.iter().filter(|e| is_effort(e)).cloned().collect::<Vec<_>>().join(", ")) ". Shown for the choice of a line's model; it changes nothing by itself." }
        }
    }
}

/// The drawer of one provider.
fn drawer(c: &StudioCard<'_>, t: &ProviderTile) -> Markup {
    let draw = c.desk.admin();
    let name = safe_text(&t.name, 48);
    let (tone, word) = state(t);
    let pending = t.pending.as_ref().filter(|p| p.expires_in_secs > 0 && super::ai_models::is_verification_uri(&p.verification_uri));
    let account = t.account.as_deref().and_then(crate::bridges::label);
    let flow = if t.methods.pkce { "pkce" } else { "device" };
    html! {
        section.drawer id="provider-drawer" aria-labelledby="provider-drawer-h" tabindex="-1" {
            div.ch.drawer-heading {
                (provider_emblem(&t.id))
                h3 id="provider-drawer-h" { (name) }
                (badge(tone, word))
            }
            p.small { (safe_text(&t.help, 300)) }
            @if let Some(a) = &account { p.small { "Account: " (a) "." } }
            @if t.leaves_local_network { p.small { (line_mark(Tone::Warn)) "Case details leave your network when this provider answers." } }
            @if t.methods.signs_in() {
                div.drawer-part {
                    h4 { "Account sign-in" }
                    @if let (Some(p), Some(d)) = (pending, draw) {
                        p { "A sign-in is under way. " @if let Draw::Form(csrf) = d { (super::ai_models::sign_in_link(csrf, "studio", &t.id, &p.verification_uri)) } @else { "In a live session, open the provider’s sign-in page." } }
                        @if let Some(code) = p.user_code.as_deref().and_then(crate::bridges::label) {
                            p { "Type this code there: " span.user-code { (code) } }
                        }
                        p.small.countdown { "It lapses in about " ((p.expires_in_secs / 60).max(1)) " minutes. The code names this attempt; it is not a password." }
                        @if p.paste {
                            (d.post("/models/studio/paste", html! {
                                (d.hidden("provider", &t.id))
                                (d.field(&Field::text(&format!("{}-pasted", t.id), "pasted", "The address your browser came back to", MAX_PASTED).required().help("After you agree at the provider, your browser goes to an address that may not load. Copy it whole from the address bar and paste it here.")))
                                (d.main_button("Finish signing in"))
                            }))
                        } @else {
                            (d.post("/models/studio/poll", html! { (d.hidden("provider", &t.id)) (d.main_button("I have signed in")) }))
                        }
                        (d.post("/models/studio/cancel", html! { (d.hidden("provider", &t.id)) (d.button("Cancel")) }))
                    } @else if let Some(d) = draw {
                        div.acts {
                            @if t.connected {
                                (d.post("/models/studio/start", html! { (d.hidden("provider", &t.id)) (d.button("Reconnect")) }))
                                (d.post("/models/studio/cancel", html! { (d.hidden("provider", &t.id)) (d.button("Disconnect")) }))
                            } @else {
                                (d.post("/models/studio/start", html! { (d.hidden("provider", &t.id)) (d.main_button(&format!("Sign in with {name}"))) }))
                            }
                        }
                        p.small {
                            @if t.methods.pkce { "Your browser goes to " (name) " and comes back to an address you paste here (PKCE). " }
                            @if t.methods.device_code { "A short code is shown here to type at " (name) "'s page on any device (RFC 8628). " }
                            @if !t.sign_in_ready && t.needs_oauth_app { "It needs your own OAuth app first: see the settings below." }
                        }
                    }
                    @if t.needs_oauth_app || t.methods.pkce {
                        (oauth_app(&t.id, flow, c, !t.sign_in_ready && t.needs_oauth_app))
                    }
                }
            }
            @if t.connected || t.methods.api_key || t.methods.local_url {
                div.drawer-part {
                    h4 { @if t.methods.signs_in() && t.methods.api_key { "Or use an API key" } @else if t.group == ProviderGroup::LocalServer { "Server" } @else { "API key" } }
                    @if let Some(d) = draw {
                        @if t.connected && t.methods.signs_in() {
                            div.acts {
                                (d.post("/models/studio/verify", html! { (d.hidden("provider", &t.id)) (d.button("Verify connection")) }))
                                (d.post("/models/studio/refresh", html! { (d.hidden("provider", &t.id)) (d.button("Refresh models")) }))
                            }
                        }
                        @if t.methods.api_key || t.methods.local_url {
                            (d.post("/models/studio/verify", html! {
                                (d.hidden("provider", &t.id))
                                (d.hidden("with", "key"))
                                div.fields {
                                    (key_fields(d, t))
                                    @if t.methods.api_key {
                                        (d.field(&Field::text(&format!("{}-key", t.id), "key", if t.group == ProviderGroup::LocalServer { "Key (optional)" } else { "API key" }, MAX_KEY).kind("password").help("Used for this one check and kept by nothing. To put it to work, give it to a model line above.")))
                                    }
                                }
                                (d.main_button("Verify connection"))
                            }))
                        }
                    }
                    p.small { "A check asks the provider for its model list once. Its answer is reduced to whether the key or session works; nothing it said is shown." }
                }
            }
            @if let Some(m) = &t.models {
                div.drawer-part { h4 { "Models" } (models_list(m)) }
            }
            @if t.id == "vercel" && t.connected {
                div.drawer-part {
                    h4 { "Team" }
                    @if let Some(d) = draw {
                        (d.post("/models/studio/teams", html! { (d.hidden("provider", &t.id)) (d.button("List my teams")) }))
                    }
                    p.small { "The Vercel AI Gateway bills a team. List the account's teams, then name one in the key check above or in the model line's settings." }
                }
            }
            @if !t.efforts.is_empty() {
                div.drawer-part { (efforts(c, t)) }
            }
            p.fine { a href=(STUDIO_ANCHOR) { "Close" } }
        }
    }
}

/// The drawer of the owner's own OAuth or OIDC provider.
fn custom_drawer(c: &StudioCard<'_>) -> Markup {
    html! {
        section.drawer id="provider-drawer" aria-labelledby="provider-drawer-h" tabindex="-1" {
            div.ch.drawer-heading {
                (provider_emblem(CUSTOM_OAUTH))
                h3 id="provider-drawer-h" { "Custom OAuth / OIDC" }
                (badge(Tone::Info, "Your own app"))
            }
            p.small { "The tiles here are the manager's fixed catalog of 38 providers; no file adds a tile. The manager's " code { "oauth-providers.toml" } " holds your own registered app (its client id and scopes) for a catalog provider that signs in by the device code flow or by PKCE, and that tile then offers its sign-in." }
            p.small { "A provider of your own that signs in the same way and answers OpenAI's model API can be listed in that file too. It is signed in from \u{201c}Sign in at a model provider\u{201d} on this page, not as a tile here. A server reached by its address and a key uses the Custom tile." }
            (oauth_app("my-provider", "device", c, true))
            p.fine { a href=(STUDIO_ANCHOR) { "Close" } }
        }
    }
}

/// What a provider answered to "has the sign-in finished".
pub fn poll_result(poll: OAuthPoll, provider: &str) -> Markup {
    let back = tile_href(provider);
    html! {
        (super::ai_models::oauth_poll(poll))
        p.fine { a href=(back) { "Back to the provider" } }
    }
}

/// The words of a connection check's outcome.
pub fn verify_words(outcome: &str) -> (Tone, &'static str, &'static str) {
    match outcome {
        "verified" => (Tone::Ok, "It works.", "The provider listed its models for this key or session."),
        "verified_no_model_list" => (Tone::Info, "The server answered without a model list.", "Enter a model id by hand. This answer cannot confirm the key."),
        "rejected_invalid_key" => (Tone::Bad, "The provider refused this key.", "Check that it was copied whole. Nothing was kept."),
        "rejected_permission_or_quota" => (Tone::Warn, "The key lacks permission, or the account needs credit.", "Nothing was kept."),
        "rate_limited" => (Tone::Warn, "The provider is limiting requests.", "Try again later. Nothing was kept."),
        "unverifiable_until_first_call" => (Tone::Info, "Only a model call can confirm this.", "Its model list is public, so listing it proves nothing about the key."),
        _ => (Tone::Unknown, "The answer could not be read.", "Nothing was kept."),
    }
}

/// What a connection check gave.
pub fn verify_result(v: &StudioVerify, provider: &str) -> Markup {
    let (tone, title, body) = verify_words(&v.outcome);
    html! {
        (notice(tone, title, body))
        p {
            @if let Some(ms) = v.latency_ms { (ms) " ms" }
            @if let Some(n) = v.models { " \u{b7} " (n) " models listed" }
        }
        p.small { "A key typed for this check was used for this one try only." }
        p.fine { a href=(tile_href(provider)) { "Back to the provider" } }
    }
}

/// What refreshing a provider's models gave.
pub fn models_result(m: &StudioModels, provider: &str) -> Markup {
    html! {
        (notice(Tone::Ok, "Listed again.", "The list below is what the provider answered now."))
        (models_list(m))
        p.fine { a href=(tile_href(provider)) { "Back to the provider" } }
    }
}

/// The teams of the signed-in Vercel account.
pub fn teams_result(teams: &[StudioTeam]) -> Markup {
    html! {
        @if teams.is_empty() { (notice(Tone::Info, "No team was listed.", "The account's own scope is used.")) }
        @else {
            (notice(Tone::Ok, "The account's teams.", "Name one as the Team ID of the key check, or of the model line."))
            ul.teams { @for t in teams.iter().take(32) { li { strong { (safe_text(&t.name, 64)) } " " code { (safe_text(&t.id, 64)) } } } }
        }
        p.fine { a href=(tile_href("vercel")) { "Back to Vercel" } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridges::ProviderStudioUiBridge;
    use crate::views::desk::{AdminLock, Looker};

    fn tiles() -> Vec<ProviderTile> {
        crate::bridges::demo::Studio.tiles()
    }

    fn card(desk: Desk<'_>, q: &StudioQuery) -> String {
        let tiles = tiles();
        let clamped = q.provider.as_deref().map(|p| crate::bridges::demo::Studio.clamp_effort(p, q.effort.as_deref().unwrap_or("default")));
        studio_card(&StudioCard { desk, tiles: Some(&tiles), query: q, clamped: clamped.as_deref() }).into_string()
    }

    #[test]
    fn all_38_providers_are_tiles_in_four_sections_and_none_is_a_dead_stub() {
        let unlocked = Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked };
        let html = card(unlocked, &StudioQuery::default());
        assert_eq!(crate::bridges::catalog::PROVIDERS.len(), 38);
        for (id, ..) in crate::bridges::catalog::PROVIDERS {
            assert!(html.contains(&format!("href=\"/models?provider={id}#provider-drawer\"")), "{id}");
        }
        for (g, n) in [("account-sign-in", 7), ("cloud-api-keys", 19), ("enterprise-regional", 6), ("local-servers", 6)] {
            assert!(html.contains(&format!("<h3 id=\"{g}-h\">")), "{g}");
            let at = html.find(&format!("id=\"{g}-h\"")).unwrap();
            assert!(html[at..].contains(&format!("<span class=\"count\">({n})</span>")), "{g}");
        }
        assert!(html.contains("38 providers \u{b7} 3 connected") && html.contains("Custom OAuth / OIDC"));
        // Wave 30E: each tile, the owner's own app's too, opens with its emblem, silent beside
        // the name; the catalog's counts are unchanged by it.
        assert_eq!(html.matches("<span class=\"emblem em-").count(), 39, "{html}");
        for (id, ..) in crate::bridges::catalog::PROVIDERS {
            let at = html.find(&format!("href=\"/models?provider={id}#provider-drawer\"")).unwrap();
            let tile = &html[at..at + html[at..].find("</a>").unwrap()];
            assert!(tile.contains(&crate::views::provider_emblems::provider_emblem(id).into_string()) && tile.contains("<span class=\"ptile-name\">"), "{id}: {tile}");
            assert!(tile.find("class=\"emblem ").unwrap() < tile.find("ptile-name").unwrap(), "{id}: the emblem comes first");
        }
        assert!(html.contains("id=\"provider-studio\" aria-labelledby=\"provider-studio-h\" tabindex=\"-1\""));
        for never in ["Sign-in unavailable", "<select", "<script", " style=", "<form"] {
            assert!(!html.contains(never), "{never}");
        }
    }

    #[test]
    fn every_account_provider_opens_an_active_sign_in_with_a_key_where_it_takes_one() {
        let unlocked = Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked };
        for (id, name, group, methods, ..) in crate::bridges::catalog::PROVIDERS.iter().filter(|p| p.2 == ProviderGroup::AccountSignIn) {
            let html = card(unlocked, &StudioQuery { provider: Some((*id).into()), ..Default::default() });
            assert!(html.contains("id=\"provider-drawer\""), "{id}");
            // The open drawer's head: the provider's emblem, its name as the heading, its status.
            let head = format!("<div class=\"ch drawer-heading\">{}<h3 id=\"provider-drawer-h\">", crate::views::provider_emblems::provider_emblem(id).into_string());
            assert!(html.contains(&head) && html.contains("aria-labelledby=\"provider-drawer-h\" tabindex=\"-1\""), "{id}");
            let connected = matches!(*id, "openrouter" | "vercel");
            let pending = *id == "github";
            if pending {
                assert!(html.contains("action=\"/models/studio/poll\"") && html.contains("<span class=\"user-code\">WDJB-MJHT</span>") && html.contains("action=\"/models/studio/cancel\""), "{id}");
                let path = crate::views::ai_models::sign_in_path("tok", "studio", "github", "https://github.com/login/device");
                assert!(html.contains(&format!("href=\"{path}\" rel=\"noopener noreferrer\"")) && !html.contains("https://"));
                assert!(html.contains("Open github.com"));
            } else if connected {
                assert!(html.contains(">Reconnect</button>") && html.contains(">Disconnect</button>") && html.contains("action=\"/models/studio/refresh\""), "{id}");
            } else {
                assert!(html.contains(&format!(">Sign in with {name}</button>")) && html.contains("action=\"/models/studio/start\""), "{id}");
            }
            assert_eq!(html.contains("Or use an API key"), methods.api_key, "{id}");
            assert_eq!(group, &ProviderGroup::AccountSignIn);
            assert!(html.contains("OAuth app settings (optional)") && !html.contains("Sign-in unavailable"), "{id}");
            // A key field is a password field, and the page never carries a value in it.
            if methods.api_key {
                assert!(html.contains("type=\"password\" name=\"key\"") && !html.contains("name=\"key\" value"), "{id}");
            }
        }
        // Vercel: the team list; reasoning: the clamped effort.
        let vercel = card(unlocked, &StudioQuery { provider: Some("vercel".into()), effort: Some("high".into()), ..Default::default() });
        assert!(vercel.contains("action=\"/models/studio/teams\"") && vercel.contains("carries it as it is"));
        let github = card(unlocked, &StudioQuery { provider: Some("github".into()), effort: Some("high".into()), ..Default::default() });
        assert!(!github.contains("Reasoning effort"), "GitHub Models takes no effort");
        // A choice of region is radio buttons, never a drop-down.
        let qwen = card(unlocked, &StudioQuery { provider: Some("qwen".into()), ..Default::default() });
        assert!(qwen.contains("type=\"radio\" name=\"endpoint\" value=\"dashscope-intl.aliyuncs.com\" checked required") && !qwen.contains("<select"));
    }

    #[test]
    fn the_oauth_block_takes_only_public_values_and_never_a_secret() {
        let q = StudioQuery::parse(Some("provider=huggingface&client_id=abc-123.apps&scopes=read%20inference&effort=low&x=1"));
        assert_eq!(q, StudioQuery { provider: Some("huggingface".into()), effort: Some("low".into()), client_id: Some("abc-123.apps".into()), scopes: Some("read inference".into()) });
        let block = oauth_block("huggingface", "device", &q);
        assert!(block.contains("DEVICE-AUTHORIZATION-ENDPOINT") && block.contains("TOKEN-ENDPOINT") && !block.contains("://"));
        assert!(block.contains("client_id = \"abc-123.apps\"") && block.contains("scopes = [\"read\", \"inference\"]") && !block.contains("secret"));
        for bad in ["provider=Hugging", "provider=-x", "provider=a%22b", "client_id=a%22b", "client_id=a%20b", "client_id=%3Cscript%3E", "scopes=%20a", "scopes=a%20%20b", "effort=max"] {
            let q = StudioQuery::parse(Some(bad));
            assert_eq!((q.provider, q.client_id, q.scopes, q.effort), (None, None, None, None), "{bad}");
        }
        let long = format!("client_id={}", "a".repeat(MAX_CLIENT_ID + 1));
        assert_eq!(StudioQuery::parse(Some(&long)).client_id, None);
        // Drawn escaped inside the page.
        let unlocked = Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked };
        let html = card(unlocked, &StudioQuery { provider: Some(CUSTOM_OAUTH.into()), client_id: Some("pub-id".into()), ..Default::default() });
        assert!(html.contains("client_id = &quot;pub-id&quot;") && html.contains("method=\"get\" action=\"/models#provider-drawer\""));
        // The owner's own app's drawer wears that tile's emblem, never one made from the example
        // app's id.
        let custom = crate::views::provider_emblems::provider_emblem(CUSTOM_OAUTH).into_string();
        assert!(html.contains(&format!("<div class=\"ch drawer-heading\">{custom}<h3 id=\"provider-drawer-h\">Custom OAuth / OIDC</h3>")), "{html}");
        // L4: the drawer says what the file does: an app for a provider of the catalog, never a
        // new tile; a provider of the owner's own signs in from the sign-in card.
        assert!(html.contains("fixed catalog of 38 providers; no file adds a tile") && html.contains("not as a tile here"), "{html}");
        assert!(!html.contains("it is listed here with its sign-in"));
    }

    #[test]
    fn locked_signed_out_and_the_demo_have_nothing_to_press_and_no_address_to_follow() {
        let q = StudioQuery { provider: Some("github".into()), ..Default::default() };
        for desk in [Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, Desk::OFF, Desk { who: Looker::SignedOut, lock: AdminLock::Locked }] {
            let html = card(desk, &q);
            assert!(!html.contains("method=\"post\"") && !html.contains("https://") && html.contains("GitHub Models"), "{desk:?}");
        }
        let demo = card(Desk::PREVIEW, &q);
        assert!(!demo.contains("<form class=\"desk-form\"") && !demo.contains("<button class=\"button wide") && demo.contains("WDJB-MJHT"));
        let none = studio_card(&StudioCard { desk: Desk::PREVIEW, tiles: None, query: &q, clamped: None }).into_string();
        assert!(none.contains("does not offer its model providers"));
    }

    #[test]
    fn what_a_provider_names_is_escaped_text() {
        let mut list = tiles();
        list[0].name = "<img src=x>".into();
        list[0].account = Some("<b>me</b>".into());
        list[0].models = Some(StudioModels { ids: vec!["<script>x</script>".into()], total: 1, stale: false });
        let q = StudioQuery { provider: Some("openrouter".into()), ..Default::default() };
        let html = studio_card(&StudioCard { desk: Desk::PREVIEW, tiles: Some(&list), query: &q, clamped: None }).into_string();
        assert!(!html.contains("<img") && !html.contains("<b>me") && !html.contains("<script>x") && html.contains("&lt;script&gt;x"));
        let v = verify_result(&StudioVerify { outcome: "<b>".into(), latency_ms: Some(12), models: Some(3) }, "openrouter").into_string();
        assert!(v.contains("could not be read") && !v.contains("<b>"));
    }
}
