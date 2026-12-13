//! The Settings page (`/settings`, both consoles; `UI-DESIGN.md` section 3, "Settings").
//!
//! Simple first: "The ones that matter most" (at most eight lines: what the system does by
//! itself, the models, the common ones the manager marks, and this browser's two display
//! choices), then how settings are changed today, then "All settings": a search (a GET form, as
//! the case list's) and the ten groups, each a fold, closed unless searched or asked for with
//! `?open=`. Inside a group each setting shows its plain name, its value, its default and what it
//! does; a second fold under it holds where it is kept, its key, what is allowed, when a change
//! takes effect and, where a wrong value is dangerous, the caution.
//!
//! Everything the manager supplies is text it wrote from its own settings; it is escaped and
//! bounded like every value. A secret is only "set" or "not set" ([`Setting::shown`]).

use maud::{Markup, html};

use super::{badge, line_mark, notice, safe_text};
use crate::display::{Accent, Display, Finish, Motion, link};
use crate::settings::SettingsTab;
use crate::live::LiveReading;
use crate::logic::Tone;
use crate::settings::{
    Acting, Group, MAX_TOP_LINES, MAX_WORDS_CHARS, ModelLine, PageFold, Place, SETTINGS_NOT_SUPPLIED, Setting, Settings, SettingsQuery,
    console_version, display_settings,
};

/// The page's heading of the top part.
pub const TOP: &str = "The ones that matter most";
/// The page's heading of the rest.
pub const ALL: &str = "All settings";
/// How settings are changed when the console takes changes.
pub const HOW_CHANGED_HERE: &str = "A few settings can be changed here once you are signed in: the daily message's hour and the hourly budgets of the front line and the second line. The manager checks each change before it takes it, and puts it back by itself if it does not settle. Every other setting is changed by an operator on the manager's machine, as its fold says.";
/// What the confirm step says the manager does with a change.
pub const MANAGER_CHECKS: &str = "The manager checks it first: that this setting may be changed from the console, that the new value is allowed, and that the value shown is still the one in force. Then it takes it, watches its next two health records, and puts the old value back by itself if they are not healthy. Nothing else changes.";
/// The refusal of a change whose setting changed since the page was drawn.
pub const SETTING_CHANGED: &str = "This setting changed. Look again.";
/// How settings are changed today.
pub const HOW_CHANGED: &str = "Settings are changed today in the manager's site file, by an operator on the manager's machine. The manager checks every value when it starts and refuses a file with a wrong one. Changing them here needs sign-in and a change inbox, which are not set up on this console; only the two display choices change here, for this browser.";
/// What the search looks in.
pub const SEARCH_HELP: &str = "Looks in each setting's plain name and its key, nothing else.";

/// What the page is drawn from.
#[derive(Clone, Debug)]
pub struct SettingsView<'a> {
    /// The manager's settings, as read.
    pub reading: &'a LiveReading<Settings>,
    /// The search and the group to open.
    pub query: &'a SettingsQuery,
    /// This browser's display choices.
    pub display: Display,
    /// Whether this visitor may change settings here.
    pub change: ChangeAccess<'a>,
}

/// Whether this visitor may change settings from the console (the live console with sign-in and
/// a change inbox only).
#[derive(Clone, Copy, Debug, Default)]
pub enum ChangeAccess<'a> {
    /// No change inbox: the page is as before, read-only but the display choices.
    #[default]
    Off,
    /// Set up, but not signed in: no form, a link to sign in.
    SignedOut,
    /// Signed in more than 14 days ago: no form, a link to sign in again.
    Stale,
    /// Signed in recently: the forms, and the requests the inbox holds.
    Forms {
        /// The newest request for each changeable setting; `None` when the inbox could not be read.
        asked: Option<&'a [crate::changes::Asked]>,
    },
}

impl ChangeAccess<'_> {
    fn on(&self) -> bool {
        !matches!(self, ChangeAccess::Off)
    }
}

/// The setting of id `id` the console may offer a change of: in the allow-list and marked
/// changeable by the reader. With its group.
pub fn changeable<'a>(all: &'a Settings, id: &str) -> Option<(Group, &'a Setting, &'a crate::settings::Changeable)> {
    if !crate::changes::is_number_setting(id) {
        return None;
    }
    all.groups.iter().flat_map(|g| g.settings.iter().map(move |s| (g.group, s))).find_map(|(g, s)| {
        (s.id == id).then_some(()).and(s.change.as_ref()).map(|c| (g, s, c))
    })
}

/// The values the page offers for a changeable setting: the manager's range within the console's
/// own bounds. `None` when they do not meet.
pub fn offered_range(id: &str, c: &crate::settings::Changeable) -> Option<(u32, u32)> {
    let (lo, hi) = crate::changes::bounds(id)?;
    let (lo, hi) = (lo.max(c.min), hi.min(c.max));
    (lo <= hi).then_some((lo, hi))
}

/// Where the page goes back to after a change: the setting in its open group (the group each
/// changeable setting belongs to is fixed).
pub fn change_back(id: &str) -> String {
    if crate::changes::is_mode_setting(id) {
        return MODE_ANCHOR.to_owned();
    }
    if crate::changes::is_admin_setting(id) {
        return super::admin::MODELS_ANCHOR.to_owned();
    }
    let group = if id == crate::changes::DAILY_HOUR { Group::Messages } else { Group::Models };
    format!("/settings?open={}#setting-{}", group.id(), anchor(id))
}

fn words(s: &str) -> String {
    safe_text(s, MAX_WORDS_CHARS)
}

fn default_words(differs: bool) -> &'static str {
    if differs { "changed from the default" } else { "the default" }
}

fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn join_and(parts: &[String]) -> String {
    match parts {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// One line of the top part: its plain name, its value, whether it is the default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopLine {
    /// Its plain name.
    pub name: String,
    /// Its value in words.
    pub value: String,
    /// Whether it differs from the default; `None` when that is not known.
    pub differs: Option<bool>,
    /// A display choice's id, for the links that change it here.
    pub display: Option<String>,
}

/// What the system does by itself, summarised from every switch of closing and of an action.
fn acting_line(all: &Settings) -> TopLine {
    let count = |group: Group, acting: Acting| all.of(group).iter().filter(|s| s.acting == Some(acting)).count();
    let real = (count(Group::Cases, Acting::ForReal), count(Group::Actions, Acting::ForReal));
    let trial = (count(Group::Cases, Acting::Trial), count(Group::Actions, Acting::Trial));
    let off = (count(Group::Cases, Acting::Off), count(Group::Actions, Acting::Off));
    let switches: Vec<&Setting> = [Group::Cases, Group::Actions].into_iter().flat_map(|g| all.of(g)).filter(|s| s.acting.is_some()).collect();
    let name = "Watches only, or also acts".to_owned();
    if switches.is_empty() {
        return TopLine { name, value: "not supplied by the manager".into(), differs: None, display: None };
    }
    let part = |(rules, actions): (usize, usize)| {
        let mut p = Vec::new();
        if rules > 0 {
            p.push(counted(rules, "closing rule", "closing rules"));
        }
        if actions > 0 {
            p.push(counted(actions, "action", "actions"));
        }
        join_and(&p)
    };
    let mut said = Vec::new();
    if real.0 + real.1 == 0 {
        let mut s = "watches and decides in trial; nothing is done for real".to_owned();
        let mut detail = Vec::new();
        if trial.0 + trial.1 > 0 {
            detail.push(format!("{} in trial", part(trial)));
        }
        if off.0 + off.1 > 0 {
            detail.push(format!("{} off", part(off)));
        }
        if !detail.is_empty() {
            s.push_str(&format!(" ({})", detail.join("; ")));
        }
        said.push(s);
    } else {
        said.push(format!("acts for real: {}", part(real)));
        if trial.0 + trial.1 > 0 {
            said.push(format!("in trial: {}", part(trial)));
        }
        if off.0 + off.1 > 0 {
            said.push(format!("off: {}", part(off)));
        }
    }
    TopLine { name, value: said.join("; "), differs: Some(switches.iter().any(|s| s.differs)), display: None }
}

/// Whether the models are reviewing, and which fill each line. In the Models group the review
/// switch is the first setting without a line; each line's first setting names its model.
fn models_line(all: &Settings) -> TopLine {
    let models = all.of(Group::Models);
    let name = "Models".to_owned();
    let Some(switch) = models.iter().find(|s| s.line.is_none()) else {
        return TopLine { name, value: "not supplied by the manager".into(), differs: None, display: None };
    };
    let lines: Vec<String> = ModelLine::ALL
        .into_iter()
        .map(|l| {
            let filled = models.iter().find(|s| s.line == Some(l)).and_then(|s| match &s.value {
                crate::settings::Value::Words(_) => Some(s.shown(&s.value)),
                crate::settings::Value::NotSet => None,
            });
            let line = match l {
                ModelLine::Front => "front line",
                ModelLine::Second => "second line",
                ModelLine::Big => "the big model",
            };
            format!("{line}: {}", filled.unwrap_or_else(|| "not set up".into()))
        })
        .collect();
    TopLine { name, value: format!("{}; {}", switch.shown(&switch.value), lines.join("; ")), differs: Some(switch.differs), display: None }
}

/// The top part's lines: what the system does by itself, the models, up to four common ones the
/// manager marks (outside Models, in group order), then the three display choices.
pub fn top_lines(reading: &LiveReading<Settings>, display: Display) -> Vec<TopLine> {
    let mut out = Vec::new();
    if let LiveReading::Available(all) = reading {
        out.push(acting_line(all));
        out.push(models_line(all));
        let room = MAX_TOP_LINES - out.len() - display_settings(display).len();
        let common = Group::ALL
            .into_iter()
            .filter(|g| !matches!(g, Group::Models | Group::Display))
            .flat_map(|g| all.of(g))
            .filter(|s| s.common && s.acting.is_none())
            .take(room);
        for s in common {
            out.push(TopLine { name: words(&s.name), value: s.shown(&s.value), differs: Some(s.differs), display: None });
        }
    }
    for s in display_settings(display) {
        out.push(TopLine { name: s.name.clone(), value: s.shown(&s.value), differs: Some(s.differs), display: Some(s.id.clone()) });
    }
    out
}

/// The links that change a display choice, beside its line: every other finish, every other
/// accent, or the other motion.
fn display_links(id: &str, d: Display, back: &str) -> Markup {
    html! {
        @if id == "display.finish" {
            span.set-change {
                " Change to: "
                @for (i, f) in Finish::ALL.into_iter().filter(|f| *f != d.finish).enumerate() {
                    @if i > 0 { ", " }
                    a href=(link("finish", f.word(), back)) { (f.name()) }
                }
                "."
            }
        } @else if id == "display.accent" {
            span.set-change {
                " Change to: "
                @for (i, a) in Accent::ALL.into_iter().filter(|a| *a != d.accent).enumerate() {
                    @if i > 0 { ", " }
                    a href=(link("accent", a.word(), back)) { (a.name()) }
                }
                "."
            }
        } @else if id == "display.motion" {
            span.set-change {
                " Change to: "
                @match d.motion {
                    Motion::On => a href=(link("motion", "paused", back)) { "paused" },
                    Motion::Paused => a href=(link("motion", "on", back)) { "live" },
                }
                "."
            }
        }
    }
}

fn not_supplied_note(reading: &LiveReading<Settings>) -> Option<Markup> {
    match reading {
        LiveReading::Available(_) => None,
        LiveReading::Unavailable(c) if *c == SETTINGS_NOT_SUPPLIED => Some(html! {
            p.case-say.not-supplied { (line_mark(Tone::Unknown)) "This manager does not hand its settings to the console yet, so only this console's own are shown." }
        }),
        LiveReading::Busy => Some(notice(Tone::Warn, "Store busy.", "The manager was writing, and this page does not wait for it. Its settings are not shown. Reload in a moment.")),
        LiveReading::Unavailable(code) => Some(html! {
            (notice(Tone::Unknown, "Settings: unknown.", &format!("The manager's settings {}.", crate::live::not_read_words(code))))
            p.fine { "Code: " code { (code) } }
        }),
    }
}

/// The page body.
pub fn render(v: &SettingsView<'_>) -> Markup {
    render_with(v, None)
}

/// [`render`], with the admin settings ([`super::admin`]) where they are set up.
pub fn render_with(v: &SettingsView<'_>, admin: Option<&super::admin::AdminPage<'_>>) -> Markup {
    render_all(v, admin, None)
}

/// [`render_with`], with the operating-mode card ([`mode_card`]) before "All settings".
pub fn render_all(v: &SettingsView<'_>, admin: Option<&super::admin::AdminPage<'_>>, modes: Option<&ModeCard<'_>>) -> Markup {
    render_page(v, admin, modes, &PageParts::default())
}

// ------------------------------------------------------------- the page's order (Wave 30D)

/// One of the page's own folds, drawn by the part of the console that owns its cards: a panel
/// that is one line until it is opened, saying in that line what is in it.
#[derive(Clone, Debug)]
pub struct FoldPart {
    /// Which fold.
    pub fold: PageFold,
    /// What its line says first.
    pub title: String,
    /// Its status, short: a badge.
    pub status: Markup,
    /// A few words more beside the status, when there is something to say.
    pub note: Option<String>,
    /// Open because something in it is active, asked for or just changed.
    pub open: bool,
    /// The cards it holds, each with its own anchor, as they were drawn before.
    pub body: Markup,
}

/// What the page holds besides the manager's settings, the admin card and the operating mode.
#[derive(Clone, Debug, Default)]
pub struct PageParts {
    /// "Sign-in on this device" (`#sign-in`), where the console has sign-in.
    pub sign_in: Option<Markup>,
    /// The page's own folds, in page order: schedules, resources, drafts.
    pub folds: Vec<FoldPart>,
    /// The line under everything.
    pub footer: Option<Markup>,
    /// The site's operating mode (Trial, Learning, Live) and the emergency stop, above the
    /// monitoring switches (Wave 35G); `None` on a console without Actions & Quarantine.
    pub site_mode: Option<Markup>,
    /// The Actions & Quarantine category (Wave 35G).
    pub actions: Option<Markup>,
}

/// What a fold's line says when nothing in it is active.
pub const NONE_ACTIVE: &str = "None active";
/// What the "All settings" fold's line says after its heading.
pub const ALL_SUB: &str = "search & advanced reference";
/// Every setting, with "All settings" open.
pub const ALL_OPEN: &str = "/settings?open=all#settings-all";

fn jump_label(f: PageFold) -> &'static str {
    match f {
        PageFold::Schedules => "Schedules",
        PageFold::Resources => "Resources",
        PageFold::Drafts => "Drafts",
        PageFold::All => "All settings",
    }
}

/// The drafts card's own anchor, inside the drafts fold ([`crate::ops_state::drafts_card`]).
const DRAFTS_CARD: &str = "routine-drafts";

/// A fold's address: the page with it open, at it. A link, so it opens without script.
fn fold_href(f: PageFold, anchor: &str) -> String {
    format!("/settings?open={}#{anchor}", f.id())
}

/// The row of links at the top: the cards on this page, then the setup guide and the models.
fn jump_bar(admin: bool, parts: &PageParts) -> Markup {
    html! {
        div.settings-jump {
            nav.jump aria-label="Settings on this page" {
                ul {
                    li { a href="#operating-mode" { "Monitoring mode" } }
                    @if admin { li { a href="#admin-access" { "Admin" } } }
                    li { a href="#settings-top" { "Display" } }
                    li { a href="#theme" { "Theme" } }
                    @if parts.sign_in.is_some() { li { a href="#sign-in" { "Devices" } } }
                    // Drafts leads to its card inside the fold, opened by the address (Wave 30E).
                    @for f in &parts.folds {
                        @let anchor = if f.fold == PageFold::Drafts { DRAFTS_CARD } else { f.fold.anchor() };
                        li { a href=(fold_href(f.fold, anchor)) { (jump_label(f.fold)) } }
                    }
                    li { a href=(ALL_OPEN) { (jump_label(PageFold::All)) } }
                    li.jump-out { a href=(super::setup::SETUP_PATH) { "Setup guide" } }
                    li.jump-out { a href="/models" { "AI & Models" } }
                }
            }
        }
    }
}

/// One fold: closed unless something in it is active or the address asks for it.
pub fn card_fold(f: &FoldPart, asked: Option<PageFold>) -> Markup {
    html! {
        details.card-fold id=(f.fold.anchor()) open[f.open || asked == Some(f.fold)] {
            summary {
                span.fold-title { (f.title) }
                span.fold-status { (f.status) @if let Some(n) = &f.note { " " span.fold-note { (n) } } }
            }
            div.card-fold-body { (f.body) }
        }
    }
}

/// The whole page body: the ones that matter most, then the row of links, then trial or live,
/// the admin card and this device's sign-in, each open; then the folds, each one line until
/// opened; and "All settings" last, folded too unless searched or asked for. The top part stays
/// first so that a phone's first screen still shows its heading and five of its lines.
pub fn render_page(v: &SettingsView<'_>, admin: Option<&super::admin::AdminPage<'_>>, modes: Option<&ModeCard<'_>>, parts: &PageParts) -> Markup {
    let back = v.query.href();
    let lines = top_lines(v.reading, v.display);
    // Each category of the two panes (Wave 31) is one wrapper the stylesheet can tuck away in a
    // tab view; the cards inside keep their own ids, order and folds.
    let selected = v.query.effective_tab();
    let cat = |t: SettingsTab| if t == selected { format!("set-cat cat-{} is-current", t.word()) } else { format!("set-cat cat-{}", t.word()) };
    let asked = v.query.effective_fold();
    html! {
        section.card.settings-top id="settings-top" aria-labelledby="settings-top-h" {
            h2 id="settings-top-h" { (TOP) }
            @if let Some(n) = not_supplied_note(v.reading) { (n) }
            ul.top-lines {
                @for l in &lines {
                    li.top-line {
                        span.top-name { (l.name) ": " } span.top-value { (l.value) }
                        span.top-default { " · " @match l.differs { Some(d) => (default_words(d)), None => "not known" } }
                        @if let Some(id) = &l.display { (display_links(id, v.display, &back)) }
                    }
                }
            }
        }
        // Under the top part, not above it: on a phone the top part opens the first screen.
        (jump_bar(admin.is_some(), parts))
        (theme_section(v.display, &back, &cat(SettingsTab::Theme)))
        div class=(cat(SettingsTab::Mode)) {
            @if let Some(site) = &parts.site_mode { (site) }
            @if let Some(m) = modes { (mode_card_recorded(m, &recorded_of(v.reading))) } @else { (modes_not_here()) }
        }
        @if let Some(actions) = &parts.actions { div class=(cat(SettingsTab::Actions)) { (actions) } }
        @if let Some(a) = admin { div class=(cat(SettingsTab::Admin)) { (super::admin::access_card(a)) } }
        @if let Some(s) = &parts.sign_in { div class=(cat(SettingsTab::Devices)) { (s) } }
        @for f in &parts.folds { div class=(cat(SettingsTab::of_fold(f.fold))) { (card_fold(f, asked)) } }
        p.settings-how { (if v.change.on() { HOW_CHANGED_HERE } else { HOW_CHANGED }) }
        div class=(cat(SettingsTab::All)) { (all_part(v, &back, admin)) }
        @if let Some(f) = &parts.footer { (f) }
    }
}

/// The Theme category (`#theme`, `?tab=theme`): Black & Ivory's three finishes, three accents
/// and motion. Links only: it works without the manager's settings and without Admin Mode.
fn theme_section(d: Display, back: &str, class: &str) -> Markup {
    html! {
        section class={ "card " (class) } id="theme" aria-labelledby="theme-h" {
            h2 id="theme-h" { "Theme" }
            p.small {
                "How this console looks in this browser. "
                "Now: Black & Ivory, " (d.finish.name()) ", " (d.accent.name()) " accent; motion: " (d.motion.name()) "."
            }
            (super::look_picker(d, back, "theme"))
        }
    }
}

/// The page in two panes (Wave 31): the categories beside the page's cards. A category is a link
/// to `?tab=`; the one shown first is marked `aria-current`. With an explicit tab the stylesheet
/// shows that category alone, unless a fragment names a card elsewhere on the page.
pub fn studio(v: &SettingsView<'_>, admin: bool, parts: &PageParts, body: Markup) -> Markup {
    let selected = v.query.effective_tab();
    let listed = |t: &SettingsTab| match t {
        SettingsTab::Admin => admin,
        SettingsTab::Devices => parts.sign_in.is_some(),
        SettingsTab::Schedules | SettingsTab::Resources | SettingsTab::Drafts => parts.folds.iter().any(|f| SettingsTab::of_fold(f.fold) == *t),
        SettingsTab::Actions => parts.actions.is_some(),
        SettingsTab::Mode | SettingsTab::Theme | SettingsTab::All => true,
    };
    let href = |t: SettingsTab| SettingsQuery { tab: Some(t), ..SettingsQuery::default() }.href();
    html! {
        div.settings-studio {
            div.settings-cats {
                p.cats-label id="settings-cats-h" { "Categories" }
                ul aria-labelledby="settings-cats-h" {
                    @for t in SettingsTab::ALL.iter().filter(|t| listed(t)) {
                        li { a href=(href(*t)) aria-current=[(*t == selected).then_some("true")] { (t.name()) } }
                    }
                }
            }
            div.settings-pane data-tab=[v.query.tab.map(|_| selected.word())] { (body) }
        }
    }
}

/// Where the operating-mode card would be, on a console that does not show it (Wave 30B, the
/// setup guide's last link). Nothing to press.
fn modes_not_here() -> Markup {
    html! {
        section.card.operating-mode id="operating-mode" aria-labelledby="operating-mode-h" {
            h2 id="operating-mode-h" { "Monitoring mode \u{2014} Trial vs Live" }
            p { "Trial and live are switched on the live console of the manager, under an admin unlock. This console does not show them." }
        }
    }
}

/// The id of the console's own row for its offline IP databases ([`with_geoip_setting`]).
pub const GEOIP_SETTING_ID: &str = "inputs.geoip_dir";

/// The settings as read, with one read-only row in Inputs for the console's offline IP
/// databases (`geoip_dir` in the console's own settings file, [`crate::sources::load_geoip_dir`])
/// when the console names a folder (`status` is what loading it found). A reading the manager did
/// not supply, a console that names no folder, or settings that already hold such a row are
/// returned as they are: no group, fold, tab or form is added.
pub fn with_geoip_setting(reading: LiveReading<Settings>, dir: Option<&std::path::Path>, status: Option<&str>) -> LiveReading<Settings> {
    let (LiveReading::Available(mut all), Some(status)) = (reading.clone(), status) else { return reading };
    if all.groups.iter().flat_map(|g| &g.settings).any(|s| s.id == GEOIP_SETTING_ID || s.key.ends_with("geoip_dir")) {
        return reading;
    }
    let value = dir.map_or(crate::settings::Value::NotSet, |d| crate::settings::Value::Words(safe_text(&d.display().to_string(), 200)));
    let row = Setting {
        id: GEOIP_SETTING_ID.to_owned(),
        key: "geoip_dir".to_owned(),
        place: Place::ConsoleFile,
        name: "Offline IP location databases".to_owned(),
        what: format!("Where the console reads country, city and AS databases (.mmdb) to place the addresses of cases and traffic. {}", safe_text(status, 600)),
        differs: dir.is_some(),
        value,
        default: crate::settings::Value::NotSet,
        allowed: Some("An absolute folder without \u{201c}..\u{201d}, holding City or Country and ASN databases, each at most 128 MiB".to_owned()),
        restart: true,
        common: false,
        caution: None,
        secret: false,
        acting: None,
        line: None,
        change: None,
        last_change: None,
    };
    match all.groups.iter_mut().find(|g| g.group == Group::Inputs) {
        Some(g) => g.settings.push(row),
        None => all.groups.push(crate::settings::GroupSettings { group: Group::Inputs, settings: vec![row] }),
    }
    LiveReading::Available(all)
}

/// Every group with its settings: the manager's, then the console's own.
fn groups(v: &SettingsView<'_>) -> Vec<(Group, Vec<Setting>)> {
    let supplied = match v.reading {
        LiveReading::Available(s) => Some(s),
        _ => None,
    };
    Group::ALL
        .into_iter()
        .filter_map(|g| {
            let mut list: Vec<Setting> = supplied.map(|s| s.of(g).into_iter().cloned().collect()).unwrap_or_default();
            match g {
                Group::Display => list.extend(display_settings(v.display)),
                Group::About => list.push(console_version()),
                _ if supplied.is_none() => return None,
                _ => {}
            }
            Some((g, list))
        })
        .collect()
}

fn all_part(v: &SettingsView<'_>, back: &str, admin: Option<&super::admin::AdminPage<'_>>) -> Markup {
    let q = v.query;
    let groups = groups(v);
    let shown: Vec<(Group, Vec<&Setting>)> = groups.iter().map(|(g, list)| (*g, list.iter().filter(|s| q.matches(s)).collect::<Vec<_>>())).collect();
    let matching: usize = shown.iter().map(|(_, l)| l.len()).sum();
    let supplied = matches!(v.reading, LiveReading::Available(_));
    let groups_shown = shown.iter().filter(|(_, l)| q.q.is_empty() || !l.is_empty()).count();
    let open = !q.q.is_empty() || q.open.is_some() || q.effective_fold() == Some(PageFold::All);
    let count = if q.q.is_empty() { counted(groups_shown, "group", "groups") } else { format!("{matching} matching") };
    html! {
        section.settings-all id="settings-all" aria-labelledby="settings-all-h" {
            details.card-fold id=(PageFold::All.anchor()) open[open] {
                // The heading is a child of the summary itself, never inside a span: a summary
                // may hold one heading among its phrasing content (Wave 30E).
                summary.fold-all-line {
                    h2.fold-h id="settings-all-h" { (ALL) }
                    span.fold-sub { " \u{2014} " (ALL_SUB) }
                    span.fold-status { (badge(Tone::Info, &count)) }
                }
                div.card-fold-body {
                    form.settings-search method="get" action="/settings" role="search" {
                        label for="settings-q" { "Find a setting" }
                        div.search-row {
                            input #settings-q type="search" name="q" value=(q.q) maxlength=(crate::settings::MAX_QUERY_CHARS) autocomplete="off" spellcheck="false" aria-describedby="settings-q-help";
                            button.button type="submit" { "Find" }
                        }
                        p.case-help id="settings-q-help" { (SEARCH_HELP) }
                    }
                    @if !q.q.is_empty() {
                        @if matching == 0 {
                            p.case-empty { "No setting's name or key has \u{201c}" (q.q) "\u{201d}. " a href=(ALL_OPEN) { "Show all settings" } }
                        } @else {
                            p.showing { "Showing the settings whose name or key has \u{201c}" (q.q) "\u{201d}: " (matching) ". " a href=(ALL_OPEN) { "Show all" } }
                        }
                    }
                    @if !supplied && q.q.is_empty() {
                        p.fine { "The other eight groups (machines and sensors, inputs, cases and closing, models, actions, messages, keeping and storage, sign-in and access) are shown when the manager supplies its settings." }
                    }
                    @for (g, list) in &shown {
                        @if q.q.is_empty() || !list.is_empty() {
                            (group_fold(*g, list, !q.q.is_empty() || q.open == Some(*g), q.q.is_empty(), back, v, admin))
                        }
                    }
                }
            }
        }
    }
}

fn group_fold(
    g: Group,
    list: &[&Setting],
    open: bool,
    whole: bool,
    back: &str,
    v: &SettingsView<'_>,
    admin: Option<&super::admin::AdminPage<'_>>,
) -> Markup {
    let (ch, display) = (&v.change, v.display);
    let changed = list.iter().filter(|s| s.differs).count();
    let count = if whole {
        format!(
            "{}, {}",
            counted(list.len(), "setting", "settings"),
            if changed == 0 { "all at their defaults".to_owned() } else { format!("{changed} changed from the default") }
        )
    } else {
        format!("{} matching", counted(list.len(), "setting", "settings"))
    };
    html! {
        details.fold.set-group id={ "group-" (g.id()) } open[open] {
            summary { span.set-title { span.set-group-name { (g.name()) } span.set-group-count { ": " (count) } } }
            div.fold-body {
                p.layer-what { (g.says()) }
                @if g == Group::Models {
                    @if let Some(a) = admin.filter(|_| whole) { (super::admin::model_controls(a)) }
                    @for s in list.iter().filter(|s| s.line.is_none()) { (setting(s, 3, back, ch, display)) }
                    @for l in ModelLine::ALL {
                        @let of: Vec<&&Setting> = list.iter().filter(|s| s.line == Some(l)).collect();
                        @if whole || !of.is_empty() {
                            div.set-line {
                                h3 { (l.name()) }
                                p.layer-what { (l.says()) }
                                @if of.iter().all(|s| s.value == crate::settings::Value::NotSet) { p { (line_mark(Tone::Info)) "Not set up on this manager." } }
                                @for s in of { (setting(s, 4, back, ch, display)) }
                            }
                        }
                    }
                } @else {
                    @for s in list { (setting(s, 3, back, ch, display)) }
                }
            }
        }
    }
}

/// An id a page anchor can carry: letters, digits and dashes, at most 64.
fn anchor(id: &str) -> String {
    id.chars().take(64).map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect()
}

/// How an operator changes a setting today, by where it is kept.
fn how_changed(place: Place) -> &'static str {
    match place {
        Place::SiteFile => "by an operator, in the manager's site file, then a restart of the manager",
        Place::WatchFile => "by an operator, in the stall checker's settings file; it reads it on each run",
        Place::CommandLine => "by an operator, in the command that starts the manager, then a restart",
        Place::BuiltIn => "only with a new build",
        Place::Browser => "here, with the links beside it, for this browser only",
        Place::ConsoleFile => "by an operator, in the console's own settings file, then a restart of the console",
    }
}

fn setting(s: &Setting, level: u8, back: &str, ch: &ChangeAccess<'_>, display: Display) -> Markup {
    let name = words(&s.name);
    // A form only for a setting of the console's own allow-list that the manager marks changeable.
    let here = s.change.as_ref().filter(|_| ch.on() && crate::changes::is_number_setting(&s.id));
    let takes_effect = match (s.place, s.restart) {
        (Place::Browser, _) => "at once, in this browser",
        (Place::BuiltIn, _) => "with a new build",
        (Place::ConsoleFile, _) => "when the console restarts",
        (_, true) => "when the manager restarts",
        (_, false) => "at once",
    };
    html! {
        div.setting id={ "setting-" (anchor(&s.id)) } {
            @if level == 3 { h3.set-name { (name) } } @else { h4.set-name { (name) } }
            dl.ev-facts {
                div { dt { "Now" } dd { (s.shown(&s.value)) @if s.differs { span.set-differs { " (changed from the default)" } } (display_links(&s.id, display, back)) } }
                div { dt { "Default" } dd { (s.shown(&s.default)) } }
                div { dt { "What it does" } dd { (words(&s.what)) } }
            }
            @if s.caution.is_some() { p.set-care.tone-warn { (line_mark(Tone::Warn)) "Take care: a wrong value here can do harm. Why is under \u{201c}More about it\u{201d}." } }
            (change_line(s, ch))
            @if let Some(c) = here { (change_fold(s, c, ch)) }
            details.fold.set-more {
                summary { "More about it" }
                div.fold-body {
                    dl.ev-facts {
                        div { dt { "Kept in" } dd { (s.place.words()) } }
                        div { dt { "Its key" } dd { code { (words(&s.key)) } } }
                        div { dt { "Allowed" } dd { (s.allowed.as_deref().map_or_else(|| "not said".to_owned(), words)) } }
                        div { dt { "A change takes effect" } dd { @if here.is_some() { "when the manager has checked it" } @else { (takes_effect) } } }
                        @if here.is_none() { div { dt { "How it is changed" } dd { (how_changed(s.place)) } } }
                        @if s.secret { div { dt { "A secret" } dd { "Only whether it is set is shown, never its value." } } }
                        @if let Some(c) = &s.caution { div { dt { "Take care" } dd { (words(c)) } } }
                    }
                }
            }
        }
    }
}

fn when(at: i64) -> String {
    crate::logic::format_time(Some(at as f64))
}

/// What became of the newest change asked for from the console, and a request still waiting for
/// the manager to read it. Nothing for a setting never changed here.
fn change_line(s: &Setting, ch: &ChangeAccess<'_>) -> Markup {
    let asked = match ch {
        ChangeAccess::Forms { asked: Some(list) } => list.iter().find(|a| a.setting == s.id && s.last_change.as_ref().is_none_or(|l| a.seq > l.seq)),
        _ => None,
    };
    let tone = |l: &crate::settings::LastChange| {
        if l.outcome == "applied" { Tone::Ok } else if l.outcome == "checking" { Tone::Info } else { Tone::Warn }
    };
    html! {
        @if let Some(l) = &s.last_change {
            p.set-changed {
                (line_mark(tone(l)))
                "Changed from the console on " (when(l.asked_at)) ", from " (crate::changes::value_words(&s.id, &l.from))
                " to " (crate::changes::value_words(&s.id, &l.to)) " · " (l.outcome_words())
                @if let Some(d) = l.decided_at { span.fine { " (decided " (when(d)) ")" } }
            }
        }
        @if let Some(a) = asked {
            p.set-changed {
                (line_mark(Tone::Info))
                "Asked on " (when(a.at)) " to change it to " (crate::changes::value_words(&s.id, &a.new_value)) ": waiting for the manager to check it."
            }
        }
    }
}

/// Why a model line's calls an hour can be set, said under its "Change it here" form (Wave 34B):
/// a guardrail the operator sets, not a ceiling the site file fixes.
pub const LIMIT_SETTINGS_HELP: &str = "Optional guardrail against runaway API bills or GPU overload \u{2014} set up to 3,600 calls an hour anytime.";

/// The small fold with the form that leads to the confirm step (a GET: it writes nothing).
fn change_fold(s: &Setting, c: &crate::settings::Changeable, ch: &ChangeAccess<'_>) -> Markup {
    let field = format!("change-{}", anchor(&s.id));
    html! {
        details.fold.set-change {
            summary { "Change it here" }
            div.fold-body {
                @match (ch, offered_range(&s.id, c)) {
                    (ChangeAccess::SignedOut, _) => p { "Sign in to change it here. " a href="/sign-in?back=%2Fsettings" { "Sign in" } "." },
                    (ChangeAccess::Stale, _) => p { "Your sign-in is more than 14 days old. " a href="/sign-in?back=%2Fsettings" { "Sign in again" } " to change it here." },
                    (_, None) => p { (line_mark(Tone::Info)) "The manager takes no change of it just now." },
                    (_, Some((lo, hi))) => form.set-change-form method="get" action="/settings/change" {
                        input type="hidden" name="setting" value=(s.id);
                        input type="hidden" name="old" value=(c.current);
                        p.fine { "Now: " (crate::changes::value_words(&s.id, &c.current)) "." }
                        label for=(field) { (if crate::model_control::Slot::ALL.into_iter().any(|sl| sl.per_hour() == s.id) { super::admin::CALLS_PER_HOUR } else { "New value" }) }
                        @if s.id == crate::changes::DAILY_HOUR {
                            select id=(field) name="value" {
                                @for h in lo..=hi {
                                    @let code = h.to_string();
                                    option value=(code) selected[code == c.current] { (crate::changes::value_words(&s.id, &code)) }
                                }
                            }
                        } @else {
                            @let slot = crate::model_control::Slot::ALL.into_iter().find(|sl| sl.per_hour() == s.id);
                            @let help = format!("{field}-help");
                            input id=(field) type="number" name="value" inputmode="numeric" min=(lo) max=(hi) step="1" required value=(c.current.parse::<u32>().map_or(hi, |n| n.clamp(lo, hi))) aria-describedby=(help);
                            @match slot {
                                Some(sl) => p.fine id=(help) { (super::admin::limit_range_help(sl, lo, hi)) " " (LIMIT_SETTINGS_HELP) },
                                None => p.fine id=(help) { "From " (lo) " to " (hi) " calls per hour. " (LIMIT_SETTINGS_HELP) },
                            }
                        }
                        @match crate::model_control::Slot::ALL.into_iter().find(|sl| sl.per_hour() == s.id) {
                            Some(sl) => button.button type="submit" { "Next: check the Line " (super::admin::line_number(sl)) " limit" },
                            None => button.button type="submit" { "Next: check the change" },
                        }
                    },
                }
            }
        }
    }
}

/// The confirm step (`GET /settings/change`): what will change and that the manager checks it
/// first. It writes nothing; its one form is the POST that records the request.
pub fn confirm(s: &Setting, old: &str, value: &str, csrf: &str, request_id: &str, back: &str) -> Markup {
    confirm_asking(&format!("Change {}", words(&s.name)), &s.id, old, value, csrf, request_id, back)
}

/// [`confirm`], with the question in other words, for the setting of id `id`.
pub fn confirm_asking(question: &str, id: &str, old: &str, value: &str, csrf: &str, request_id: &str, back: &str) -> Markup {
    let from = crate::changes::value_words(id, old);
    let to = crate::changes::value_words(id, value);
    html! {
        section.card id="change-confirm" aria-labelledby="change-confirm-h" {
            h2 id="change-confirm-h" { (question) "?" }
            p { "From " strong { (from) } " to " strong { (to) } "." }
            p { (MANAGER_CHECKS) }
            p.fine { "The page shows what became of it once the manager has checked it, usually within a few minutes." }
            form method="post" action="/settings/change" {
                input type="hidden" name="csrf" value=(csrf);
                input type="hidden" name="request_id" value=(request_id);
                input type="hidden" name="setting" value=(id);
                input type="hidden" name="old" value=(old);
                input type="hidden" name="value" value=(value);
                button.button.wide type="submit" { "Ask the manager to change it" }
            }
            p { a.button.wide href=(back) { "Leave it as it is" } }
        }
    }
}

/// The page body of a refused change.
pub fn change_refusal(r: crate::views::phone::Refusal) -> Markup {
    use crate::views::phone::Refusal;
    html! {
        @match r {
            Refusal::Changed => (notice(Tone::Warn, SETTING_CHANGED, "Its value is not the one the page showed, or the manager no longer takes a change of it, so nothing was asked.")),
            Refusal::Stale => {
                (notice(Tone::Warn, "Your sign-in is more than 14 days old.", "Nothing was asked."))
                p { a.button.wide href="/sign-in?back=%2Fsettings" { "Sign in again" } }
            }
            Refusal::SignedOut => {
                (notice(Tone::Warn, "You are not signed in.", "Nothing was asked."))
                p { a.button.wide href="/sign-in?back=%2Fsettings" { "Sign in" } }
            }
            Refusal::Csrf => (notice(Tone::Bad, "This form was not accepted.", "It did not come from this sign-in. Nothing was asked.")),
            Refusal::BadForm => (notice(Tone::Bad, "This form was not accepted.", "It is not one this console drew, or the value is not one the manager takes. Nothing was asked.")),
            Refusal::Conflict => (notice(Tone::Bad, "This change was already asked for differently.", "The same form cannot ask for two changes. Nothing new was asked.")),
            Refusal::Full => (notice(Tone::Warn, "The change inbox is full.", "Nothing was asked. An operator has to make room on the manager's machine.")),
            Refusal::NotSetUp => (notice(Tone::Info, "Changing settings is not set up on this console.", "Nothing can be asked here.")),
            Refusal::Nothing => (notice(Tone::Info, "This setting cannot be changed here.", "Only the daily message's hour and the two model lines' hourly budgets can be, and only while the manager takes them.")),
            // Refusals of signing a device out, which never reach this page.
            Refusal::OldSignIn | Refusal::NoDevice | Refusal::Unavailable => (notice(Tone::Unknown, "Not asked.", "The store could not be used just now. Try again in a moment.")),
        }
        p.fine { a href="/settings" { "Back to Settings" } }
    }
}

// ------------------------------------------------------------------ operating mode (Wave 30B)

/// Where the operating-mode card is.
pub const MODE_ANCHOR: &str = "/settings#operating-mode";
/// What the card says first.
pub const MODE_LEAD: &str = "Switch sensors and alerts from trial to live whenever you are ready \u{2014} no forced waiting period.";
/// What the card says of what stays watch-only.
pub const WATCH_ONLY_NOTE: &str = "These record what they would do and never auto-hide alerts or block machines from the browser. Real containment uses the separate 2FA/hardware-key approval flow (sg-guardian).";
/// The badge of what stays watch-only.
pub const WATCH_ONLY: &str = "Watch-only in v1.0.0";

/// Who may press the operating-mode switches.
#[derive(Clone, Copy, Debug)]
pub enum ModeAccess<'a> {
    /// Admin settings or the change inbox are not set up on this console.
    Off,
    /// Not signed in.
    SignedOut,
    /// Signed in more than 14 days ago.
    Stale,
    /// Signed in, admin settings locked.
    Locked,
    /// Signed in and unlocked, with the session's CSRF token.
    Unlocked(&'a str),
    /// The demo: the look of the switches, nothing to press.
    Preview,
}

/// What the operating-mode card is drawn from.
#[derive(Clone, Debug)]
pub struct ModeCard<'a> {
    /// What the manager's health record says; `None` when it could not be read.
    pub modes: Option<&'a crate::changes::ModesNow>,
    /// Who looks.
    pub access: ModeAccess<'a>,
    /// The newest requests in the change inbox, for a switch still waiting for the manager.
    pub asked: Option<&'a [crate::changes::Asked]>,
    /// Now.
    pub now: f64,
}

/// How long a switch asked for is said to be on its way, in seconds.
const ASKED_SHOWN_SECONDS: i64 = 600;

fn mode_badge(code: Option<&str>) -> Markup {
    match code {
        Some("on") => badge(Tone::Ok, "Live cases on"),
        Some("shadow") => badge(Tone::Info, "Shadow (trial)"),
        Some("off") => badge(Tone::Unknown, "Off in the site file"),
        Some("live") => badge(Tone::Ok, "Live alarms"),
        Some("trial") => badge(Tone::Info, "Trial test"),
        _ => badge(Tone::Unknown, "Not known"),
    }
}

/// The stable name of a monitoring switch (Wave 36A): what is on while it is pressed.
fn switch_name(setting: &str) -> &'static str {
    if setting == crate::changes::PUBLICATION_ROLE { "Live alarms" } else { "Live cases" }
}

/// A monitoring switch as a pill (Wave 35G): pressed while the setting is live, named by what is
/// on then (`Live cases`, `Live alarms`), and described by the line that says what pressing it
/// does (`described`, an element id). `submit`: a form's button; else the demo's look, disabled,
/// with its lock reason.
fn mode_switch(current: Option<&str>, setting: &str, described: &str, submit: bool) -> Markup {
    let on = matches!(current, Some("on" | "live"));
    let name = switch_name(setting);
    html! {
        @if submit { button.sg-switch type="submit" aria-pressed=(if on { "true" } else { "false" }) aria-describedby=(described) { (super::quarantine::switch_inside(on, name, None)) } }
        @else { span.sg-switch data-on=(if on { "true" } else { "false" }) aria-disabled="true" aria-describedby=(described) { (super::quarantine::switch_inside(on, name, Some("Sample: nothing to press"))) } }
    }
}

/// The value a switch moves to from `current`, and its button.
fn next_of(setting: &str, current: &str) -> Option<(&'static str, &'static str)> {
    match (setting, current) {
        (crate::changes::AGENT_CASES_MODE, "shadow") => Some(("on", "Turn live cases on")),
        (crate::changes::AGENT_CASES_MODE, "on") => Some(("shadow", "Go back to shadow (trial)")),
        (crate::changes::PUBLICATION_ROLE, "trial") => Some(("live", "Switch to live alarms")),
        (crate::changes::PUBLICATION_ROLE, "live") => Some(("trial", "Go back to trial test messages")),
        _ => None,
    }
}

/// The change the manager recorded last for each mode setting, from its settings file: the
/// setting's console name and what became of the request.
fn recorded_of(reading: &LiveReading<crate::settings::Settings>) -> Vec<(&'static str, &crate::settings::LastChange)> {
    let LiveReading::Available(settings) = reading else { return Vec::new() };
    settings
        .groups
        .iter()
        .flat_map(|g| &g.settings)
        .filter_map(|s| Some((crate::changes::mode_of_settings_id(&s.id)?, s.last_change.as_ref()?)))
        .collect()
}

fn mode_control(c: &ModeCard<'_>, setting: &str, recorded: &[(&'static str, &crate::settings::LastChange)]) -> Markup {
    let modes = c.modes;
    let current = modes.and_then(|m| m.code(setting));
    let newest = c.asked.and_then(|list| list.iter().find(|a| a.setting == setting)).filter(|a| (c.now.floor() as i64).saturating_sub(a.at) < ASKED_SHOWN_SECONDS);
    // What the manager recorded of this setting's newest request, once it has decided it: a
    // request it has taken or refused is no longer waiting, whatever is in force now.
    let decided = newest.and_then(|a| {
        recorded.iter().find(|(s, l)| *s == setting && l.seq >= a.seq && l.outcome != "checking").map(|(_, l)| (a, *l))
    });
    let asked = newest.filter(|a| decided.is_none() && Some(a.new_value.as_str()) != current);
    let no_phone = setting == crate::changes::PUBLICATION_ROLE && current == Some("trial") && modes.is_some_and(|m| !m.publishing);
    html! {
        @if let Some(a) = asked {
            p.set-changed { (line_mark(Tone::Info)) "Asked at " (when(a.at)) " to switch to " (crate::changes::mode_words(&a.new_value)) ": waiting for the manager to take it." }
        }
        @if let Some((a, l)) = decided.filter(|(a, l)| l.seq == a.seq && l.outcome != "applied") {
            p.set-changed { (line_mark(Tone::Warn)) "Asked at " (when(a.at)) " to switch to " (crate::changes::mode_words(&a.new_value)) ": " (l.outcome_words()) "." }
        }
        @match c.access {
            ModeAccess::Off => p.fine { "Switching needs admin settings and a change inbox on this console." },
            ModeAccess::SignedOut => p { a href="/sign-in?back=%2Fsettings" { "Sign in" } " to switch it." },
            ModeAccess::Stale => p { "Your sign-in is more than 14 days old. " a href="/sign-in?back=%2Fsettings" { "Sign in again" } " to switch it." },
            ModeAccess::Locked => p { "Unlock admin settings to switch it. " a href="#admin-access" { "Unlock admin settings" } },
            ModeAccess::Unlocked(_) | ModeAccess::Preview if modes.is_some_and(|m| !m.switches_allowed) => {}
            ModeAccess::Unlocked(_) | ModeAccess::Preview if no_phone => p.fine { (line_mark(Tone::Info)) "Live alarms need the phone service, which this manager was not started with." },
            ModeAccess::Unlocked(csrf) => {
                @match current.and_then(|cur| next_of(setting, cur)) {
                    Some((value, label)) => form.mode-form method="post" action="/settings/mode" {
                        input type="hidden" name="csrf" value=(csrf);
                        input type="hidden" name="setting" value=(setting);
                        input type="hidden" name="value" value=(value);
                        (mode_switch(current, setting, &format!("{setting}-does"), true))
                        p.fine id={ (setting) "-does" } { "Pressing it: " (label) "." }
                    },
                    None => p.fine { (line_mark(Tone::Info)) "Not switchable from here now." },
                }
            },
            ModeAccess::Preview => {
                @if let Some((_, label)) = current.and_then(|cur| next_of(setting, cur)) {
                    div.mode-form {
                        (mode_switch(current, setting, &format!("{setting}-does"), false))
                        p.fine id={ (setting) "-does" } { "Pressing it: " (label) "." }
                    }
                }
            },
        }
    }
}

/// The operating-mode card (`id="operating-mode"`): sensor cases and alert notifications, each
/// with what is in force and, under a live admin unlock where the manager takes it, the one switch
/// to the other value; then what stays watch-only in v1.0.0 whatever is switched.
pub fn mode_card(c: &ModeCard<'_>) -> Markup {
    mode_card_recorded(c, &[])
}

/// [`mode_card`], with what the manager recorded of the newest switch of each mode, so a request
/// it has already decided no longer shows as waiting for it.
fn mode_card_recorded(c: &ModeCard<'_>, recorded: &[(&'static str, &crate::settings::LastChange)]) -> Markup {
    let modes = c.modes;
    html! {
        section.card.operating-mode id="operating-mode" aria-labelledby="operating-mode-h" {
            h2 id="operating-mode-h" { "Monitoring mode \u{2014} Trial vs Live" }
            p { (MODE_LEAD) }
            @if let ModeAccess::Preview = c.access { (notice(Tone::Info, "A sample of the card.", "Nothing here can be pressed.")) }
            @match modes {
                None => (notice(Tone::Unknown, "Not known.", "The manager's health record could not be read, so what is in force is not shown. Reload in a moment.")),
                Some(m) if !m.switches_allowed => p.fine { (line_mark(Tone::Info)) "This manager does not take these switches yet: an operator turns on allow_mode_switches in the console_changes section of its site file." },
                Some(_) => {}
            }
            div.mode-rows {
                div.mode-row id="mode-cases" {
                    h3 { "Sensor cases" }
                    p { "Now: " (mode_badge(modes.and_then(|m| m.cases.as_deref()))) }
                    p.small { "Shadow decides and records every sensor record and makes no case. Live cases on makes cases and tells you about the serious ones." }
                    (mode_control(c, crate::changes::AGENT_CASES_MODE, recorded))
                }
                div.mode-row id="mode-alerts" {
                    h3 { "Alert notifications" }
                    p { "Now: " (mode_badge(modes.and_then(|m| m.role.as_deref()))) }
                    p.small { "Trial messages are titled as a test. Live alarms are the real ones, with their real priority." }
                    (mode_control(c, crate::changes::PUBLICATION_ROLE, recorded))
                }
                div.mode-row.watch-only id="mode-watch-only" {
                    h3 { "Compiled watch-only in v1.0.0 (by design)" }
                    ul.ready-items {
                        li { strong { "Auto-closing rules" } " " (badge(Tone::Info, WATCH_ONLY)) }
                        li { strong { "Automated response actions" } " " (badge(Tone::Info, WATCH_ONLY)) }
                    }
                    p.small { (WATCH_ONLY_NOTE) }
                }
            }
            p.small { "After a switch the manager takes it on its next pass, usually within a minute. " a href="/setup" { "Setup guide" } }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::changes::{AGENT_CASES_MODE, Asked, ModesNow};
    use crate::settings::LastChange;

    const AT: i64 = 1_700_000_000;

    fn recorded(seq: u64, outcome: &str) -> LastChange {
        LastChange { seq, asked_at: AT, decided_at: Some(AT + 2), from: "shadow".into(), to: "on".into(), outcome: outcome.into() }
    }

    /// A switch asked is said to be waiting until the manager records its outcome, whatever is
    /// in force then; a refusal or a put-back is said, with its reason.
    #[test]
    fn a_switch_is_waiting_only_until_the_manager_records_its_outcome() {
        let modes = ModesNow::from_health(&serde_json::json!({
            "publication_role": "trial",
            "agent_cases": {"mode": "shadow"},
            "console_changes": {"mode_switches": {"allowed": true, "publishing": true}},
        }));
        let asked = [Asked { seq: 2, at: AT, setting: AGENT_CASES_MODE.into(), new_value: "on".into() }];
        let csrf = "c".repeat(43);
        let card = ModeCard { modes: Some(&modes), access: ModeAccess::Unlocked(&csrf), asked: Some(&asked), now: (AT + 5) as f64 };
        let draw = |last: Vec<LastChange>| {
            let recorded: Vec<(&'static str, &LastChange)> = last.iter().map(|l| (AGENT_CASES_MODE, l)).collect();
            mode_card_recorded(&card, &recorded).into_string()
        };
        const WAITING: &str = "waiting for the manager to take it";
        // Nothing recorded yet, an older request's outcome, or still being checked: waiting.
        for last in [vec![], vec![recorded(1, "applied")], vec![recorded(2, "checking")]] {
            let page = draw(last.clone());
            assert!(page.contains(WAITING), "{last:?} {page}");
        }
        // Refused, or put back: no longer waiting, and the reason is said.
        let page = draw(vec![recorded(2, "refused:admin_unlock_revoked")]);
        assert!(!page.contains(WAITING), "{page}");
        assert!(page.contains("refused: the admin unlock was locked or signed out before the manager took it"), "{page}");
        let page = draw(vec![recorded(2, "rolled_back:unhealthy")]);
        assert!(!page.contains(WAITING) && page.contains("put back: the manager was not healthy after it"), "{page}");
        // Applied while the health record still says shadow: not waiting, and no warning.
        let page = draw(vec![recorded(2, "applied")]);
        assert!(!page.contains(WAITING) && !page.contains("refused:") && !page.contains("put back:"), "{page}");
        // A newer request's outcome covers an older one too.
        assert!(!draw(vec![recorded(3, "applied")]).contains(WAITING));
    }

    // ------------------------------------------------------------- the page's order (Wave 30D)

    const NOW: f64 = 1_700_000_000.0;

    /// The page as the live console draws it for a signed-out visitor, from the made-up settings,
    /// with the schedules, resources and drafts folds drawn from `ops`, `asked` and `drafts`.
    fn page(query: &str, ops: &crate::ops_state::OpsState, asked: &[Asked], drafts: Vec<crate::ops_state::RoutineDraft>) -> String {
        page_of(LiveReading::Available(crate::settings_fixtures::demo()), query, ops, asked, drafts)
    }

    fn page_of(reading: LiveReading<Settings>, query: &str, ops: &crate::ops_state::OpsState, asked: &[Asked], drafts: Vec<crate::ops_state::RoutineDraft>) -> String {
        use crate::views::desk::Desk;
        let query = SettingsQuery::parse(Some(query));
        let view = SettingsView { reading: &reading, query: &query, display: Display::default(), change: ChangeAccess::SignedOut };
        let settings = crate::admin::AdminSettings { key_file: Some("/srv/example/admin/admin.key".into()), ..Default::default() };
        let control = LiveReading::Unavailable(crate::model_control::NOT_SUPPLIED);
        let admin = super::super::admin::AdminPage {
            settings: &settings,
            who: super::super::admin::Who::SignedOut,
            control: &control,
            asked: None,
            tester: false,
            now: NOW,
            home: super::super::admin::Home::Settings,
        };
        let card = ModeCard { modes: None, access: ModeAccess::SignedOut, asked: None, now: NOW };
        let cards = crate::views::qol::SettingsCards { desk: Desk::OFF, asked: Some(asked), notify: true, ops: Some(ops), now: NOW };
        let live = crate::fixtures::DemoLive::new(NOW, crate::fixtures::DemoState::Waiting);
        let parts = PageParts {
            sign_in: Some(crate::views::phone::settings_part(None, true, None)),
            folds: vec![
                crate::views::qol::schedules_fold(&cards),
                crate::views::resources::settings_fold(&live, Desk::OFF, false, NOW),
                crate::ops_state::drafts_fold(&LiveReading::Available(drafts)),
            ],
            footer: None,
            ..PageParts::default()
        };
        render_page(&view, Some(&admin), Some(&card), &parts).into_string()
    }

    fn idle(query: &str) -> String {
        page(query, &crate::ops_state::OpsState::default(), &[], vec![])
    }

    /// Wave 39E: the offline IP databases are one read-only row in Inputs, inside "All settings":
    /// the same four folds, no tab, and the one form (the search) for a visitor signed out.
    #[test]
    fn the_offline_ip_databases_are_one_read_only_row_of_inputs_and_add_no_fold_or_form() {
        let status = "Offline databases read: GeoLite2-City (built 2026-12-01), GeoLite2-ASN. Nothing is looked up over the network.";
        let dir = std::path::Path::new("/srv/example/geoip");
        let reading = with_geoip_setting(LiveReading::Available(crate::settings_fixtures::demo()), Some(dir), Some(status));
        let LiveReading::Available(all) = &reading else { panic!("available") };
        let rows: Vec<&Setting> = all.of(Group::Inputs).into_iter().filter(|s| s.id == GEOIP_SETTING_ID).collect();
        assert_eq!(rows.len(), 1);
        let row = rows[0];
        assert_eq!((row.key.as_str(), row.place, row.secret, row.change.is_none()), ("geoip_dir", Place::ConsoleFile, false, true));
        assert!(row.what.contains("GeoLite2-City (built 2026-12-01)") && row.differs);
        // Never twice; nothing without a folder named; nothing on a reading not supplied.
        let again = with_geoip_setting(reading.clone(), Some(dir), Some(status));
        assert_eq!(again, reading);
        let plain = LiveReading::Available(crate::settings_fixtures::demo());
        assert_eq!(with_geoip_setting(plain.clone(), None, None), plain);
        let missing: LiveReading<Settings> = LiveReading::Unavailable(SETTINGS_NOT_SUPPLIED);
        assert_eq!(with_geoip_setting(missing.clone(), Some(dir), Some(status)), missing);
        // On the page: inside the Inputs group of "All settings"; four folds, one form.
        let html = page_of(reading, "q=geoip", &crate::ops_state::OpsState::default(), &[], vec![]);
        let inputs = at(&html, "group-inputs");
        let found = html.find("Offline IP location databases").expect("the row");
        assert!(inputs < found && at(&html, "fold-all") < inputs, "inside Inputs, inside All settings");
        assert!(html.contains("/srv/example/geoip"));
        assert_eq!(html.matches("<details class=\"card-fold\"").count(), 4);
        for id in ["fold-schedules", "fold-resources", "fold-drafts", "fold-all"] {
            assert!(html.contains(&format!("id=\"{id}\"")), "{id}");
        }
        assert_eq!(html.matches("<form").count(), 1, "the search only, signed out");
    }

    /// The opening tag of the fold `id`.
    fn fold_tag<'a>(html: &'a str, id: &str) -> &'a str {
        let at = html.find(&format!("<details class=\"card-fold\" id=\"{id}\"")).unwrap_or_else(|| panic!("no fold {id}"));
        &html[at..=at + html[at..].find('>').unwrap()]
    }

    /// Whether `id` is drawn outside every fold.
    fn top_level(html: &str, id: &str) -> bool {
        let at = html.find(&format!("id=\"{id}\"")).unwrap_or_else(|| panic!("no {id}"));
        html[..at].matches("<details").count() == html[..at].matches("</details>").count()
    }

    /// Where `id` is.
    fn at(html: &str, id: &str) -> usize {
        html.find(&format!("id=\"{id}\"")).unwrap_or_else(|| panic!("no {id}"))
    }

    /// The everyday cards first and open, each outside every fold; then schedules, resources,
    /// drafts and "All settings", each a fold closed while nothing in it is active; every anchor
    /// the console links to is kept; a row of links at the top leads to each; no script, no style.
    #[test]
    fn the_everyday_cards_come_first_and_the_rest_fold_while_idle() {
        let html = idle("");
        // The top part first, then the row of links, labelled.
        assert!(html.starts_with("<section class=\"card settings-top\" id=\"settings-top\""), "{html}");
        let jump = html.find("<div class=\"settings-jump\"><nav class=\"jump\" aria-label=\"Settings on this page\">").expect("the row");
        assert_eq!(jump, html.find("</section>").unwrap() + "</section>".len(), "right under the top part");
        let row = &html[jump..jump + html[jump..].find("</nav>").unwrap()];
        for href in [
            "#operating-mode", "#admin-access", "#settings-top", "#sign-in", "/settings?open=schedules#fold-schedules",
            "/settings?open=resources#fold-resources", "/settings?open=all#settings-all", "/setup", "/models",
        ] {
            assert!(row.contains(&format!("href=\"{href}\"")), "{href}: {row}");
        }
        for label in [">Monitoring mode<", ">Admin<", ">Display<", ">Devices<", ">Schedules<", ">Resources<", ">All settings<", ">Setup guide<", ">AI &amp; Models<"] {
            assert!(row.contains(label), "{label}: {row}");
        }
        // Wave 30E: Drafts is in the row too, and leads to its card, inside the fold the address
        // opens; the link comes after Resources and before All settings, as the folds do.
        assert!(row.contains("<a href=\"/settings?open=drafts#routine-drafts\">Drafts</a>"), "{row}");
        let link = |href: &str| row.find(&format!("href=\"{href}\"")).unwrap();
        assert!(link("/settings?open=resources#fold-resources") < link("/settings?open=drafts#routine-drafts") && link("/settings?open=drafts#routine-drafts") < link("/settings?open=all#settings-all"));
        assert!((at(&html, "fold-drafts")..at(&html, "settings-all")).contains(&at(&html, "routine-drafts")), "the link's card is in the drafts fold");
        let opened = idle("open=drafts");
        assert!(fold_tag(&opened, "fold-drafts").ends_with(" open>") && opened.contains("id=\"routine-drafts\""));
        // Wave 30E: "All settings" names its disclosure with a heading that is the summary's own
        // child (a heading is not allowed inside a span). The disclosure's name, its line read
        // as text, begins with the heading's words.
        let all = &html[at(&html, "fold-all")..];
        let summary = &all[all.find("<summary").unwrap()..all.find("</summary>").unwrap()];
        assert!(summary.starts_with("<summary class=\"fold-all-line\"><h2 class=\"fold-h\" id=\"settings-all-h\">All settings</h2><span class=\"fold-sub\">"), "{summary}");
        assert!(!html.contains("<span class=\"fold-title\"><h2"), "no heading inside a span");
        let mut name = String::new();
        let mut in_tag = false;
        for c in summary.chars() {
            match c {
                '<' => in_tag = true,
                '>' => in_tag = false,
                c if !in_tag => name.push(c),
                _ => {}
            }
        }
        assert!(name.starts_with("All settings \u{2014} ") && name.contains(&ALL_SUB.replace('&', "&amp;")), "{name}");
        // In order, the everyday ones outside every fold.
        let order = ["settings-top", "operating-mode", "admin-access", "sign-in", "fold-schedules", "fold-resources", "fold-drafts", "settings-all"];
        assert!(order.windows(2).all(|w| at(&html, w[0]) < at(&html, w[1])), "{html}");
        for id in ["settings-top", "operating-mode", "admin-access", "sign-in", "settings-all"] {
            assert!(top_level(&html, id), "{id} inside a fold");
        }
        assert!(at(&html, "settings-top") < jump && jump < at(&html, "operating-mode"));
        // The row is styled as the rest of the console: its links as tall as every control, with
        // a control's corner (a pill is only for a status), wrapping at every width; a fold is a
        // panel whose line is a list row's height.
        let css = crate::assets::STYLESHEET;
        for rule in [
            ".settings-jump ul { display: flex; flex-wrap: wrap;",
            "  min-height: var(--touch);\n  padding: 0 var(--sp-3);\n  border: 1px solid var(--control-line);\n  border-radius: var(--radius);",
            "details.card-fold > summary { min-height: var(--row);",
            "details.card-fold[open] > summary::before { transform: rotate(45deg); }",
            ".card-fold-body > .card { margin: var(--sp-4) 0 0;",
        ] {
            assert!(css.contains(rule), "{rule}");
        }
        // Idle: every fold is closed, its line saying why.
        for id in ["fold-schedules", "fold-resources", "fold-drafts", "fold-all"] {
            assert!(!fold_tag(&html, id).contains(" open"), "{id}: {}", fold_tag(&html, id));
        }
        assert_eq!(html.matches("<details class=\"card-fold\"").count(), 4);
        let line = |id: &str| {
            let at = html.find(&format!("id=\"{id}\"")).unwrap();
            html[at..at + html[at..].find("</summary>").unwrap()].to_owned()
        };
        assert!(line("fold-schedules").contains("Schedules \u{2014} Away, maintenance &amp; quiet hours") && line("fold-schedules").contains(NONE_ACTIVE));
        assert!(line("fold-resources").contains("Resource limits \u{2014} Host power &amp; fleet sensor defaults") && line("fold-resources").contains("Plan: "));
        assert!(line("fold-drafts").contains("Pending routine drafts (0)") && line("fold-drafts").contains("None waiting"));
        assert!(line("fold-all").contains("<h2 class=\"fold-h\" id=\"settings-all-h\">All settings</h2>") && line("fold-all").contains(&ALL_SUB.replace('&', "&amp;")));
        // Every card keeps its own anchor, inside its own fold (before the next one begins).
        let folds = [
            ("fold-schedules", &["away", "away-h", "quiet-hours", "quiet-hours-h", "notify-test"][..]),
            ("fold-resources", &["host-resources", "host-resources-h", "fleet-resources", "fleet-resources-h"]),
            ("fold-drafts", &["routine-drafts", "routine-drafts-h"]),
            ("fold-all", &["settings-q", "group-models", "group-display", "group-about"]),
        ];
        for (n, (fold, ids)) in folds.iter().enumerate() {
            let (from, to) = (at(&html, fold), folds.get(n + 1).map_or(html.len(), |(next, _)| at(&html, next)));
            for id in *ids {
                assert!((from..to).contains(&at(&html, id)), "{id} not in {fold}");
                assert!(!top_level(&html, id), "{id} outside its fold");
            }
        }
        for id in ["settings-top-h", "operating-mode-h", "mode-cases", "mode-alerts", "admin-access-h", "sign-in-h"] {
            assert!(html.contains(&format!("id=\"{id}\"")), "{id}");
        }
        assert!(html.contains(HOW_CHANGED_HERE) && html.matches("<form").count() == 1, "the search, and no other form, for a visitor signed out");
        for forbidden in ["<script", "<style", " style=", " onclick=", " onload=", " onerror=", " onfocus=", " ontoggle=", "javascript:"] {
            assert!(!html.contains(forbidden), "{forbidden}");
        }
    }

    /// "All settings" opens for a search or `?open=` of a group or of itself; another fold opens
    /// for `?open=` of its name, and nothing else does.
    #[test]
    fn all_settings_opens_when_searched_or_asked_for() {
        for query in ["q=hour", "q=nothing-has-this", "open=models", "open=all"] {
            let html = idle(query);
            assert!(fold_tag(&html, "fold-all").ends_with(" open>"), "{query}");
            for id in ["fold-schedules", "fold-resources", "fold-drafts"] {
                assert!(!fold_tag(&html, id).contains(" open"), "{query}: {id}");
            }
        }
        assert!(idle("q=hour").contains("<details class=\"fold set-group\" id=\"group-models\" open>"));
        assert!(idle("q=hour").contains("3 matching"), "the line counts the matches");
        for (query, id) in [("open=schedules", "fold-schedules"), ("open=resources", "fold-resources"), ("open=drafts", "fold-drafts")] {
            let html = idle(query);
            assert!(fold_tag(&html, id).ends_with(" open>"), "{query}");
            assert_eq!(html.matches(" open>").count(), 1, "{query}: only that fold");
        }
        let strange = idle("open=nowhere&zz=1");
        assert!(!strange.contains(" open>") && !strange.contains("nowhere"));
    }

    /// The schedules fold opens by itself while away, maintenance or quiet hours are in force, or
    /// just after one was asked for, and says which; an old request that has run out does not
    /// open it. The drafts fold opens while a draft waits.
    #[test]
    fn schedules_and_drafts_open_while_something_in_them_is_active() {
        use crate::ops_state::{OpsState, QuietWindow};
        let now = NOW as i64;
        let schedules = |html: &str| fold_tag(html, "fold-schedules").ends_with(" open>");
        let away = OpsState { away_until: Some(now + 3_600), ..OpsState::default() };
        let html = page("", &away, &[], vec![]);
        assert!(schedules(&html) && html.contains(">Active<") && html.contains("Away until"), "{html}");
        let maintenance = OpsState { maintenance_until: Some(now + 600), ..OpsState::default() };
        assert!(schedules(&page("", &maintenance, &[], vec![])));
        // Quiet hours that hold now, and the same hours when they do not.
        let minute = ((now.rem_euclid(86_400)) / 60) as u16;
        let holding = QuietWindow { enabled: true, start_utc_minute: minute, end_utc_minute: (minute + 60) % 1440, wake_on_high: true };
        let html = page("", &OpsState { quiet: Some(holding), ..OpsState::default() }, &[], vec![]);
        assert!(schedules(&html) && html.contains("Quiet hours until"), "{html}");
        let later = QuietWindow { start_utc_minute: (minute + 120) % 1440, end_utc_minute: (minute + 180) % 1440, ..holding };
        let html = page("", &OpsState { quiet: Some(later), ..OpsState::default() }, &[], vec![]);
        assert!(!schedules(&html) && fold_tag(&html, "fold-schedules").ends_with("\"fold-schedules\">"), "{html}");
        // Asked for and not in force yet: open, said as asked, never as in force.
        let asked = [Asked { seq: 4, at: now - 60, setting: crate::changes::AWAY_MODE.into(), new_value: crate::owner_requests::OwnerRequest::Away(Some((2, String::new()))).code().unwrap() }];
        let html = page("", &OpsState::default(), &asked, vec![]);
        assert!(schedules(&html) && html.contains(">Asked for<") && html.contains("Away mode asked for") && !html.contains(">Active<"), "{html}");
        // Just asked to come back: open, so the page a form comes back to shows it.
        let back = [Asked { seq: 5, at: now - 30, setting: crate::changes::AWAY_MODE.into(), new_value: crate::owner_requests::OwnerRequest::Away(None).code().unwrap() }];
        let html = page("", &OpsState::default(), &back, vec![]);
        assert!(schedules(&html) && html.contains(NONE_ACTIVE), "{html}");
        // Long ago, run out: closed.
        let old = [Asked { seq: 4, at: now - 3 * 3_600, ..asked[0].clone() }];
        assert!(!schedules(&page("", &OpsState::default(), &old, vec![])));
        // A draft waiting.
        let draft = crate::ops_state::RoutineDraft { seq: 7, asked_at: now - 100, actor: "owner".into(), case_id: "sample-case".into(), host: "files.example".into(), rule: "5402".into(), note: "nightly".into() };
        let html = page("", &OpsState::default(), &[], vec![draft]);
        assert!(fold_tag(&html, "fold-drafts").ends_with(" open>") && html.contains("Pending routine drafts (1)") && html.contains("1 waiting for an admin"), "{html}");
        // The everyday cards stay where they were, outside every fold, whatever opens.
        for id in ["settings-top", "operating-mode", "admin-access", "sign-in"] {
            assert!(top_level(&html, id), "{id}");
        }
    }
}
