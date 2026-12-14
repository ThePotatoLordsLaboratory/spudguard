//! The AI and models page: the admin unlock bar, the three lines of models, the AI review and
//! its layers, sign-in at model providers, and what line 3 asks.
//!
//! The first three parts are [`super::admin`]'s, drawn for this page. The other two are drawn
//! here from what the manager's bridges say ([`crate::bridges`]). A token never reaches this
//! page: of a provider it knows a name, whether a token is held, and a label of the account. A
//! secret typed for an external agent is sent once and never drawn again.

use maud::{Markup, html};

use super::admin::AdminPage;
use super::desk::{Desk, DeskRefusal, Field, asked_line};
use super::{badge, line_mark, notice, safe_text};
use crate::bridges::{AgentLinkResult, OAuthFlow, OAuthPoll, OAuthProvider};
use crate::changes::{Asked, LINE3_AGENT};
use crate::logic::Tone;
use crate::owner_requests::{AgentAuth, Connector, Line3Target, MAX_AGENT_PER_HOUR, MAX_URL_CHARS, OwnerRequest};

/// Where the provider sign-in card is.
pub const OAUTH_ANCHOR: &str = "/models#provider-sign-in";
/// Where line 3's card is.
pub const LINE3_ANCHOR: &str = "/models#line3";
/// The longest address of a provider's sign-in page that is drawn as a link.
const MAX_VERIFICATION_CHARS: usize = 2_048;
/// Providers drawn at most.
const MAX_PROVIDERS: usize = 16;

/// Whether an address a bridge gave may be drawn as a link to follow: `https://`, then a DNS
/// name ([`crate::validate::is_dns_name`]) and at most a port, with no space, control or quoting
/// character, and not too long. What a browser would read as someone to sign in as is refused
/// (`https://github.com@evil.example/` goes to `evil.example`), and so is an address with no
/// host or with a number for one. Past the host the address is the provider's own.
pub fn is_verification_uri(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("https://") else { return false };
    // The authority ends at the first `/`, `?` or `#`.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    uri.len() <= MAX_VERIFICATION_CHARS
        && !authority.is_empty()
        && !authority.contains('@')
        && crate::validate::is_dns_name(host)
        && port.is_none_or(crate::validate::is_url_port)
        && uri.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '<' | '>' | '`' | '\\'))
}

/// A local link identifies a current sign-in. Never put the provider's query,
/// the operator's CSRF token or a redirect destination in a console URL.
pub(crate) fn sign_in_path(csrf: &str, source: &str, id: &str, uri: &str) -> String {
    let key = spud_proto::digest::sha256_hex(format!("{source}\0{id}\0{uri}\0{csrf}").as_bytes());
    format!("/models/sign-in/{}", key.as_str())
}

/// Show the actual destination host before the operator opens the provider.
pub(crate) fn sign_in_link(csrf: &str, source: &str, id: &str, uri: &str) -> Markup {
    if !is_verification_uri(uri) {
        return html! {};
    }
    let host = uri.trim_start_matches("https://").split(['/', '?', '#']).next().unwrap_or_default();
    html! { a.button href=(sign_in_path(csrf, source, id, uri)) rel="noopener noreferrer" { "Open " (host) } }
}

/// What the provider sign-in card is drawn from.
#[derive(Clone, Copy, Debug)]
pub struct OAuthCard<'a> {
    /// Who looks.
    pub desk: Desk<'a>,
    /// The providers the manager knows; `None` when it offers no sign-in to the console.
    pub providers: Option<&'a [OAuthProvider]>,
}

fn provider(p: &OAuthCard<'_>, x: &OAuthProvider) -> Markup {
    let draw = p.desk.admin();
    let name = safe_text(&x.name, 64);
    let account = x.account.as_deref().and_then(crate::bridges::label);
    // A sample has nothing under way; a real one shows where to go only while it is.
    let pending = x.pending.as_ref().filter(|pending| is_verification_uri(&pending.verification_uri));
    html! {
        li.provider id={ "provider-" (x.id) } {
            div {
                p { strong { (name) } " " @if x.connected { (badge(Tone::Ok, "Connected")) } @else { (badge(Tone::Info, "Not connected")) } }
                p.small {
                    @match x.flow { OAuthFlow::Pkce => "Signs in at the provider's own page and comes back (PKCE).", OAuthFlow::Device => "Signs in with a short code typed at the provider's page (device flow)." }
                    @if let Some(a) = &account { " Account: " (a) "." }
                }
                @if let (Some(pending), Some(super::desk::Draw::Form(csrf))) = (pending.filter(|p| p.expires_in_secs > 0), draw) {
                    p { "A sign-in is under way. " (sign_in_link(csrf, "oauth", &x.id, &pending.verification_uri)) }
                    @if let Some(code) = pending.user_code.as_deref().and_then(crate::bridges::label) {
                        p { "Type this code there: " span.user-code { (code) } }
                    }
                    p.small { "It lapses in about " ((pending.expires_in_secs / 60).max(1)) " minutes. The code names this attempt; it is not a password." }
                }
            }
            @if let Some(d) = draw {
                div.acts {
                    @if x.pending.is_some() {
                        @if x.flow == OAuthFlow::Pkce {
                            (d.post("/models/oauth/paste", html! {
                                (d.hidden("provider", &x.id))
                                (d.field(&Field::text(&format!("oauth-{}-pasted", x.id), "pasted", "The address your browser came back to", super::provider_studio::MAX_PASTED).required()))
                                (d.main_button("Finish signing in"))
                            }))
                        } @else {
                            (d.post("/models/oauth/poll", html! { (d.hidden("provider", &x.id)) (d.button("I have signed in")) }))
                        }
                    } @else if !x.connected {
                        (d.post("/models/oauth/start", html! { (d.hidden("provider", &x.id)) (d.button("Connect")) }))
                    }
                    @if x.connected || x.pending.is_some() {
                        (d.post("/models/oauth/disconnect", html! { (d.hidden("provider", &x.id)) (d.button(if x.connected { "Disconnect" } else { "Cancel" })) }))
                    }
                }
            }
        }
    }
}

/// The provider sign-in card.
pub fn oauth_card(p: &OAuthCard<'_>) -> Markup {
    html! {
        section.card id="provider-sign-in" aria-labelledby="provider-sign-in-h" {
            div.ch { h2 id="provider-sign-in-h" { "Sign in at a model provider" } span.status.tone-info { "Tokens stay with the manager" } }
            p { "Lets the manager use a model you have an account for. The manager keeps the token; this page is never given one, and shows only whether one is held." }
            @match p.providers {
                None => p.small { (line_mark(Tone::Info)) "This manager does not offer provider sign-in to the console." },
                Some([]) => p.small { (line_mark(Tone::Info)) "No provider is set up. They are named in the manager's " code { "oauth-providers.toml" } "." },
                Some(list) => {
                    (p.desk.admin_note(OAUTH_ANCHOR))
                    ul.providers { @for x in list.iter().filter(|x| crate::model_control::is_oauth_provider_id(&x.id)).take(MAX_PROVIDERS) { (provider(p, x)) } }
                }
            }
        }
    }
}

/// What a provider answered to "has the sign-in finished".
pub fn oauth_poll(poll: OAuthPoll) -> Markup {
    let (tone, title, body) = match poll {
        OAuthPoll::Connected => (Tone::Ok, "Signed in.", "The manager holds a token for this provider now."),
        OAuthPoll::Pending => (Tone::Info, "Not finished yet.", "Finish signing in at the provider's page, then ask again."),
        OAuthPoll::Expired => (Tone::Warn, "That sign-in lapsed.", "Start it again. Nothing was kept."),
        OAuthPoll::Denied => (Tone::Warn, "The sign-in was refused.", "You or the provider said no. Nothing was kept."),
    };
    html! {
        (notice(tone, title, body))
        p.fine { a href=(OAUTH_ANCHOR) { "Back to AI and models" } }
    }
}

// ------------------------------------------------------------------------------------- line 3

/// What line 3's card is drawn from.
#[derive(Clone, Debug)]
pub struct Line3Card<'a> {
    /// Who looks.
    pub desk: Desk<'a>,
    /// What the manager says line 3 asks now; `None` when it does not say.
    pub current: Option<&'a Line3Target>,
    /// The newest requests in the change inbox; `None` when they could not be read.
    pub asked: Option<&'a [Asked]>,
    /// Whether an address can be tried from here.
    pub can_test: bool,
    /// Whether a secret can be kept (an owner-only folder is set up for it).
    pub can_keep_secret: bool,
}

fn target_words(t: &Line3Target) -> String {
    OwnerRequest::Line3(t.clone()).words()
}

/// Line 3's card: a second model, or an external agent that only ever gives advice.
pub fn line3_card(p: &Line3Card<'_>) -> Markup {
    let draw = p.desk.admin();
    let asked = p.asked.and_then(|list| list.iter().find(|a| a.setting == LINE3_AGENT));
    let asked_target = asked.and_then(|a| match OwnerRequest::parse(LINE3_AGENT, &a.new_value) {
        Some(OwnerRequest::Line3(t)) => Some(t),
        _ => None,
    });
    // What the form starts from: what was asked last, else what is in force.
    let agent = match asked_target.as_ref().or(p.current) {
        Some(Line3Target::External(a)) => Some(a),
        _ => None,
    };
    let external_now = matches!(p.current, Some(Line3Target::External(_)));
    let per_hour = agent.map_or_else(|| "6".to_owned(), |a| a.per_hour.to_string());
    let per_hour_help = format!(
        "1 to {MAX_AGENT_PER_HOUR} calls per hour for the external agent: its own ceiling, separate from Line 3's automatic budget and from manual Ask Line 3 ({} per hour). Optional guardrail against runaway API bills or a flood of requests \u{2014} raise or lower it anytime.",
        crate::server::LINE3_PER_HOUR
    );
    let connectors: Vec<(&str, &str)> = Connector::ALL.iter().map(|c| (c.code(), c.words())).collect();
    html! {
        section.card id="line3" aria-labelledby="line3-h" {
            div.ch { h2 id="line3-h" { "What line 3 asks" } span.status.tone-info { "Read-only advice" } }
            p { "The third line looks at a proposed action a second time. It can ask a second model of another family, or an external agent. " strong { "An external agent only reads what it is sent and answers" } ": it is given no way to act, and its answer is advice." }
            @match p.current {
                Some(t) => p { (line_mark(Tone::Ok)) "In force: " (target_words(t)) "." },
                None => p.small { (line_mark(Tone::Unknown)) "This manager does not say what line 3 asks now." },
            }
            @if let (Some(a), Some(t)) = (asked, &asked_target) { (asked_line(&target_words(t), a.at)) }
            (p.desk.admin_note(LINE3_ANCHOR))
            div.targets {
                div.target.now[matches!(p.current, Some(Line3Target::SecondModel))] {
                    h3 { "A second model of another family" }
                    p.small { "The site's own setting: the model named for line 3 in the site file." }
                    @if let Some(d) = draw {
                        (d.post("/models/line3/apply", html! { (d.request_id()) (d.hidden("kind", "second_model")) (d.button("Ask the second model")) }))
                    }
                }
                div.target.now[external_now] {
                    h3 { "An external agent or webhook" }
                    p.small { "FXBot, OpenClaw or any HTTPS webhook, or one reached through a loopback SSH tunnel (127.0.0.1 and a port). It is asked at most so many times an hour and never more." }
                    @if let Some(a) = agent {
                        dl.ev-facts {
                            div { dt { "Connector" } dd { (a.connector.words()) } }
                            div { dt { "Address" } dd { code { (safe_text(&crate::owner_requests::display_agent_url(&a.url), MAX_URL_CHARS + 32)) } } }
                            div { dt { "Secret" } dd { @match &a.secret_sha256 { Some(sha) => { "Set (sha256: " (crate::owner_requests::short(sha)) "\u{2026})" }, None => { "Not set" } } } }
                            div { dt { "Most an hour" } dd { (a.per_hour) } }
                        }
                    }
                    @if let Some(d) = draw {
                        (d.post("/models/line3/apply", html! {
                            (d.request_id())
                            (d.hidden("kind", "external_agent"))
                            div.fields {
                                (d.select("line3-connector", "connector", "Connector", &connectors, agent.map_or(Connector::Webhook.code(), |a| a.connector.code())))
                                (d.select("line3-auth", "auth", "Signed with", &[(AgentAuth::Bearer.code(), "A bearer token"), (AgentAuth::Hmac.code(), "An HMAC of the request")], agent.map_or(AgentAuth::Bearer.code(), |a| a.auth.code())))
                                div.all { (d.field(&Field::text("line3-url", "url", "Address", MAX_URL_CHARS).value(agent.map(|a| crate::owner_requests::agent_url_field(&a.url))).required().help("HTTPS, or 127.0.0.1 with a port and a path for a loopback SSH tunnel (plain HTTP), with no password, query or fragment in it."))) }
                                @if p.can_keep_secret {
                                    (d.field(&Field::text("line3-secret", "secret", "Secret", 512).kind("password").help("Write only. It is kept in an owner-only file and never shown. Left empty, the one kept for this same address stays in use.")))
                                }
                                (d.field(&Field::number("line3-per-hour", "per_hour", super::admin::CALLS_PER_HOUR, "calls").value(Some(&per_hour)).help(&per_hour_help)))
                            }
                            @if !p.can_keep_secret { p.small { (line_mark(Tone::Info)) "No owner-only folder is set up on this console to keep a secret in, so an external agent can be asked for only without one." } }
                            div.acts {
                                @if p.can_test {
                                    @match d {
                                        super::desk::Draw::Form(_) => button.button.wide type="submit" formaction="/models/line3/test" { "Test connection" },
                                        super::desk::Draw::Preview => (d.button("Test connection")),
                                    }
                                }
                                (d.main_button("Ask this external agent"))
                            }
                            p.case-help { "A test sends one small request that asks for nothing. At most one every five seconds, ten a minute, one at a time. At most " (MAX_AGENT_PER_HOUR) " calls an hour can be asked for." }
                        }))
                    }
                }
            }
        }
    }
}

/// What trying an external agent's address gave. Nothing the agent said is shown.
pub fn line3_test_result(r: &AgentLinkResult) -> Markup {
    html! {
        @if r.reachable {
            (notice(Tone::Ok, "It answered.", "That it answers is all this says: nothing it said is read, and nothing was changed."))
            p { @if let Some(status) = r.status { "HTTP status " (status) " \u{b7} " } (r.latency_ms) " ms" }
        } @else {
            (notice(Tone::Warn, "It did not answer.", "Nothing was changed."))
            p.fine { "Code: " code { (crate::bridges::code_or(r.error_code.as_deref(), "not_known")) } }
        }
        p.small { "A test keeps nothing: a secret typed for it was used for this one try only." }
        p.fine { a href=(LINE3_ANCHOR) { "Back to AI and models" } }
    }
}

// ----------------------------------------------------------------------------------- the page

/// What the page is drawn from.
pub struct ModelsPage<'a> {
    /// The admin parts, when this console can show them.
    pub admin: Option<&'a AdminPage<'a>>,
    /// AI calls started in the last hour.
    pub ai_used: Option<u64>,
    /// The most an hour.
    pub ai_budget: Option<u64>,
    /// Provider sign-in.
    pub oauth: OAuthCard<'a>,
    /// Line 3.
    pub line3: Line3Card<'a>,
    /// The provider studio ([`super::provider_studio`]), when the console offers it: it takes
    /// the place of the provider sign-in card.
    pub studio: Option<Markup>,
    /// Where this console's read-only Model page is.
    pub model_href: &'a str,
    /// Each line's "Calls an hour" form, where one is drawn ([`super::admin::HourLimit`]).
    pub limits: &'a [super::admin::HourLimit],
}

/// A station of the escalation pipeline as its configuration says it is: never a call, a
/// latency or a result.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Station {
    /// Set up, in a mode; the words name the model or target.
    Configured(String),
    /// The site does not have it.
    Unavailable(&'static str),
    /// Switched off or paused.
    Off(&'static str),
    /// Not said, or not read.
    Unknown(&'static str),
}

impl Station {
    const fn word(&self) -> &'static str {
        match self {
            Station::Configured(_) => "configured",
            Station::Unavailable(_) => "unavailable",
            Station::Off(_) => "off",
            Station::Unknown(_) => "unknown",
        }
    }
}

/// A model line's station from what the manager says the console may choose.
fn slot_station(control: Option<&crate::model_control::ModelControl>, slot: crate::model_control::Slot) -> Station {
    let Some(control) = control else { return Station::Unknown("what the manager runs on this line was not read") };
    if control.paused.on {
        return Station::Off("AI review is paused: no model is asked anything");
    }
    match control.slot(slot) {
        None => Station::Unknown("the manager does not list this line"),
        Some(s) if !s.available => Station::Unavailable("not set up in the site file"),
        Some(s) if s.mode == "off" => Station::Off("switched off"),
        Some(s) => Station::Configured(format!(
            "{} \u{b7} {}",
            s.model.as_deref().map_or_else(|| "model not named".to_owned(), |m| safe_text(m, 48)),
            safe_text(&s.mode, 16)
        )),
    }
}

/// The three-line escalation pipeline (Wave 31 pass 2), above the model controls: line 1 on the
/// front line, line 2 investigating, line 3 reviewing or an external agent's advice, each as its
/// configuration says. Static: a configured line is not a successful call, and nothing here
/// measures a handoff, a latency or an error rate.
fn pipeline(p: &ModelsPage<'_>) -> Markup {
    use crate::model_control::Slot;
    let control = match p.admin.map(|a| a.control) {
        Some(crate::live::LiveReading::Available(c)) => Some(c),
        _ => None,
    };
    let line3 = match (control.map(|c| c.paused.on), p.line3.current) {
        (Some(true), _) => Station::Off("AI review is paused: no model is asked anything"),
        (_, Some(t)) => Station::Configured(target_words(t)),
        (_, None) => Station::Unknown("the manager does not say what line 3 asks"),
    };
    let stations = [
        ("Line 1", "Local / front line", slot_station(control, Slot::Front)),
        ("Line 2", "Investigation", slot_station(control, Slot::Second)),
        ("Line 3", "Review or external agent", line3),
    ];
    let usage = match (p.ai_used, p.ai_budget) {
        (Some(u), Some(b)) => format!("{u} of {b} AI calls used this hour, as the manager's record gives them."),
        (None, Some(b)) => format!("At most {b} AI calls an hour; how many were used is not known."),
        _ => "How many AI calls were used this hour is not known.".to_owned(),
    };
    html! {
        section.card.ai-pipeline aria-labelledby="ai-pipeline-h" {
            div.ch { h2 id="ai-pipeline-h" { "How a case climbs the lines" } span.small { "From the configuration: no call, latency or result is shown" } }
            svg.pipe viewBox="0 0 360 40" preserveAspectRatio="xMidYMid meet" aria-hidden="true" focusable="false" {
                line.pipe-wire x1="40" y1="20" x2="320" y2="20" {}
                @for (i, (_, _, st)) in stations.iter().enumerate() {
                    circle class={ "pipe-node pipe-" (st.word()) } cx=(40 + 140 * i) cy="20" r="11" {}
                }
            }
            ol.pipe-stations {
                @for (i, (line, role, st)) in stations.iter().enumerate() {
                    li class={ "pipe-station pipe-" (st.word()) } {
                        // Wave 32: a rounded-square badge heads each line's card (decoration).
                        span.pipe-tier aria-hidden="true" { "L" (i + 1) }
                        span.pipe-line { (line) " \u{b7} " (role) }
                        strong.pipe-state { (st.word()) }
                        span.small { @match st { Station::Configured(w) => (w), Station::Unavailable(w) | Station::Off(w) | Station::Unknown(w) => (w) } }
                    }
                }
            }
            p.small { (usage) " A case goes up a line only when the line below asks; this drawing does not show it happening." }
        }
    }
}

/// The page body.
pub fn render(p: &ModelsPage<'_>) -> Markup {
    html! {
        div.dash {
            @match p.admin {
                Some(admin) => {
                    (super::admin::unlock_bar(admin))
                    (pipeline(p))
                    (super::admin::model_lines(admin, p.limits))
                    (super::admin::ai_tiles(admin, p.ai_used, p.ai_budget))
                }
                None => {
                    (pipeline(p))
                    section.card aria-labelledby="models-off-h" {
                        h2 id="models-off-h" { "The models" }
                        p { (line_mark(Tone::Info)) "This console takes no changes, so no model can be chosen here." }
                    }
                },
            }
            @match &p.studio {
                Some(studio) => {
                    (studio)
                    (line3_card(&p.line3))
                }
                None => div.grid.c2 {
                    (oauth_card(&p.oauth))
                    (line3_card(&p.line3))
                },
            }
            p.small { "How each model did on the site's own check is on the " a href=(p.model_href) { "Model page" } "." }
        }
    }
}

/// A refusal on this page.
pub fn refusal(r: &DeskRefusal, back: &str) -> Markup {
    super::desk::refusal(r, back)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_requests::ExternalAgent;
    use crate::views::desk::{AdminLock, Looker};

    fn unlocked() -> Desk<'static> {
        Desk { who: Looker::Session("tok"), lock: AdminLock::Unlocked }
    }

    fn providers() -> Vec<OAuthProvider> {
        let p = |id: &str, name: &str, flow, connected, pending| OAuthProvider { id: id.into(), name: name.into(), flow, connected, account: Some("<i>me</i>".into()), pending };
        vec![
            p("openrouter", "OpenRouter", OAuthFlow::Pkce, true, None),
            p("github", "GitHub Models", OAuthFlow::Device, false, Some(crate::bridges::OAuthPending { verification_uri: "https://provider.example/device".into(), user_code: Some("ABCD-1234".into()), expires_in_secs: 900 })),
            p("other", "Another provider", OAuthFlow::Pkce, false, None),
            p("bad id", "Never drawn", OAuthFlow::Pkce, false, None),
            p("odd", "Odd", OAuthFlow::Pkce, false, Some(crate::bridges::OAuthPending { verification_uri: "javascript:alert(1)".into(), user_code: None, expires_in_secs: 60 })),
            p("lure", "Lure", OAuthFlow::Device, false, Some(crate::bridges::OAuthPending { verification_uri: "https://github.com@evil.example/device".into(), user_code: None, expires_in_secs: 60 })),
        ]
    }

    #[test]
    fn a_sign_in_address_is_followed_only_to_a_named_host_and_never_past_someone_s_name() {
        // What a browser reads as a name to sign in with, no host at all, a number for a host,
        // and a port that is none.
        for refused in [
            "https://user:pass@provider.example/device",
            "https://github.com@evil.example/device",
            "https://github.com:443@evil.example/device",
            "https://?code=1",
            "https://#x",
            "https://:443/device",
            "https://provider.example:0/device",
            "https://provider.example:0443/device",
            "https://provider.example:65536/device",
            "https://provider.example:/device",
            "https://provider.example:44a/device",
            "https://192.0.2.7/device",
            "https://2130706433/device",
            "https://0x7f000001/device",
            "https://provider.0x10/device",
            "https://[::1]/device",
            "https://provider..example/device",
            "https://.provider.example/device",
            "https://provider.example./device",
            "https://-provider.example/device",
            "https://provider_x.example/device",
            "https://provider.example\\@evil.example/device",
            "https://provider.example%2f@evil.example/device",
            "HTTPS://provider.example/device",
            "https:/provider.example/device",
        ] {
            assert!(!is_verification_uri(refused), "{refused}");
        }
        for followed in ["https://github.com/login/device", "https://openrouter.ai:443/auth?foo=1", "https://provider.example", "https://a.b-c.example:8443/x/y?code=AB-12#frag", "https://provider.example/@me"] {
            assert!(is_verification_uri(followed), "{followed}");
        }
        // The length is of the whole address.
        let long = format!("https://provider.example/{}", "a".repeat(MAX_VERIFICATION_CHARS));
        assert!(!is_verification_uri(&long) && is_verification_uri(long.get(..MAX_VERIFICATION_CHARS).unwrap()));
    }

    #[test]
    fn providers_show_whether_a_token_is_held_and_never_one() {
        let list = providers();
        let html = oauth_card(&OAuthCard { desk: unlocked(), providers: Some(&list) }).into_string();
        assert!(html.contains("Connected") && html.contains("Not connected") && html.contains("&lt;i&gt;me&lt;/i&gt;") && !html.contains("<i>me"));
        for action in ["/models/oauth/start", "/models/oauth/poll", "/models/oauth/disconnect"] {
            assert!(html.contains(&format!("method=\"post\" action=\"{action}\"")), "{action}");
        }
        // The provider's page is a link only for an https address, and only while a sign-in is under way.
        let link = sign_in_path("tok", "oauth", "github", "https://provider.example/device");
        assert!(html.contains(&format!("href=\"{link}\" rel=\"noopener noreferrer\"")) && html.contains("<span class=\"user-code\">ABCD-1234</span>"));
        assert!(html.contains("Open provider.example") && !html.contains("https://"));
        assert!(!html.contains("javascript:") && !html.contains("Never drawn") && !html.contains(" style=") && !html.contains("<script"));
        // An address that would be followed to another host than the one it shows is no link:
        // the provider is listed, with nowhere to go.
        assert!(html.contains("id=\"provider-lure\"") && !html.contains("evil.example") && html.matches("href=\"/models/sign-in/").count() == 1);
        // Locked, signed out, the demo: nothing to press and no address to follow.
        for desk in [Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, Desk::OFF, Desk::PREVIEW] {
            let html = oauth_card(&OAuthCard { desk, providers: Some(&list) }).into_string();
            assert!(!html.contains("<form") && !html.contains("https://") && !html.contains("/models/sign-in/") && html.contains("OpenRouter"), "{desk:?}");
        }
        assert!(oauth_card(&OAuthCard { desk: unlocked(), providers: None }).into_string().contains("does not offer provider sign-in"));
        for (uri, ok) in [("https://a.example/x?y=1", true), ("http://a.example", false), ("https://", false), ("https:///x", false), ("https://a.example/\"", false), ("https://a b", false)] {
            assert_eq!(is_verification_uri(uri), ok, "{uri}");
        }
    }

    #[test]
    fn line_three_is_advice_only_and_its_secret_is_never_drawn() {
        let agent = Line3Target::External(ExternalAgent { connector: Connector::OpenClaw, url: "https://agent.example/hook".into(), auth: AgentAuth::Hmac, secret_sha256: Some("ab".repeat(32)), per_hour: 12 });
        let card = |desk, current: Option<&Line3Target>, keep| line3_card(&Line3Card { desk, current, asked: None, can_test: true, can_keep_secret: keep }).into_string();
        let html = card(unlocked(), Some(&agent), true);
        assert!(html.contains("Read-only advice") && html.contains("An external agent only reads what it is sent and answers"));
        assert!(html.contains("formaction=\"/models/line3/test\"") && html.contains("action=\"/models/line3/apply\"") && html.contains("name=\"kind\" value=\"external_agent\""));
        assert!(html.contains("type=\"password\" name=\"secret\"") && !html.contains("name=\"secret\" value"), "a secret field starts empty");
        assert!(html.contains("Set (sha256: abababababab\u{2026})") && html.contains("inputmode=\"numeric\"") && html.contains("value=\"12\""));
        assert!(html.contains("<div class=\"target now\"><h3>An external agent or webhook</h3>"));
        assert!(!card(unlocked(), Some(&agent), false).contains("name=\"secret\""));
        let second = card(Desk { who: Looker::Session("tok"), lock: AdminLock::Locked }, Some(&Line3Target::SecondModel), true);
        assert!(!second.contains("<form") && second.contains("In force: a second model of another family.") && second.contains("<div class=\"target now\"><h3>A second model"));
        let sample = card(Desk::PREVIEW, Some(&Line3Target::SecondModel), true);
        assert!(!sample.contains("<form") && !sample.contains("<input") && sample.contains("(typed here, never shown)"));
        let result = line3_test_result(&AgentLinkResult { reachable: false, status: None, latency_ms: 0, error_code: Some("Bearer abc".into()) }).into_string();
        assert!(result.contains("<code>not_known</code>") && !result.contains("Bearer abc"));
    }
}
