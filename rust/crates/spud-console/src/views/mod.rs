//! Server-rendered pages (maud; port of `defense-ui/view.js`). No client
//! JavaScript (OD-52): every value is escaped by maud, there are no inline
//! scripts, styles or event handlers, and forms post to same-origin
//! `/operator/*` routes carrying the session CSRF token in a hidden field.

pub mod admin;
pub mod ai_models;
pub mod approval_helper;
pub mod blackbox;
pub mod brief;
pub mod case_list;
pub mod case_live;
pub mod cases;
pub mod case_decision;
pub mod case_milestones;
pub mod charts;
pub mod checklist;
pub mod checks;
pub mod case_page;
pub mod decision_card;
pub mod desk;
pub mod home;
pub mod inventory;
pub mod live;
pub mod machines;
pub mod model;
pub mod mode;
pub mod models;
pub mod needs_you;
pub mod net_evidence;
pub mod notes;
pub mod notifications;
pub mod overview;
pub mod pages;
pub mod phone;
pub mod playbooks;
pub mod provider_emblems;
pub mod provider_studio;
pub mod qol;
pub mod quarantine;
pub mod readiness;
pub mod release_onboarding;
pub mod resources;
pub mod response;
pub mod sensor_state;
pub mod sensors;
pub mod settings;
pub mod setup;
pub mod today;
pub mod today_live;
pub mod today_offline;
pub mod traffic;
pub(crate) mod network;

use maud::{DOCTYPE, Markup, html};
use serde_json::Value as Json;

use crate::logic::{Tone, UNAVAILABLE, reason_text};

/// The signed-in operator, as the page needs it.
#[derive(Clone)]
pub struct OperatorView {
    /// Actor name.
    pub actor: String,
    /// CSRF token for this session's forms.
    pub csrf: String,
}

impl std::fmt::Debug for OperatorView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorView").field("actor", &self.actor).finish_non_exhaustive()
    }
}

/// Page frame inputs.
#[derive(Debug, Clone, Default)]
pub struct Frame {
    /// `<title>` and heading.
    pub title: String,
    /// Sub-heading.
    pub sub: Option<String>,
    /// Active nav key.
    pub nav: &'static str,
    /// Operator controls configured on this console.
    pub operator_enabled: bool,
    /// The live console has separately enabled operator actions.
    pub change_controls: bool,
    /// Signed-in operator.
    pub operator: Option<OperatorView>,
    /// Meta refresh seconds for status pages (no forms on them).
    pub refresh: Option<u32>,
    /// Status message code to show (allowlisted text via `reason_text`/`message_text`).
    pub message: Option<&'static str>,
    /// Fixed banner shown above the page (for example "Sample data").
    pub banner: Option<&'static str>,
    /// Live-shadow console: the navigation lists the live pages.
    pub live: bool,
    /// The Network page has a configured directory.
    pub network: bool,
    /// The offline console has something for its Brief and Machines pages to read; the live
    /// console always lists them.
    pub desk: bool,
    /// The manager's mode, as the marker beside the name shows it (the live console only).
    pub mode: Option<mode::ModeMarker>,
    /// Light or dark, moving or still, from the display cookie.
    pub display: crate::display::Display,
    /// This page as a `back` target for the display switches (a console path).
    pub here: String,
    /// What waits for the owner, as "Needs you" shows it in the navigation.
    pub needs: needs_you::NeedsCount,
    /// Sign-in on the live console ([`crate::phone`]); `None` where it is not set up, and the
    /// footer is as before.
    pub sign_in: Option<SignInFooter>,
    /// The Overview's opening, in place of the plain page heading: it carries the page's one
    /// `<h1>`.
    pub hero: Option<Hero>,
}

/// The Overview's opening: a status, a headline and a sentence, with the contour field beside
/// them. Everything in it is the console's own words and counts; no name of a machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hero {
    /// The status's tone and word ("Needs a look").
    pub tone: Tone,
    /// The word.
    pub word: String,
    /// The headline: the page's `<h1>`.
    pub headline: String,
    /// One or two sentences under it.
    pub lede: String,
    /// The sensors on the field; `None` draws the field with none.
    pub marks: Option<charts::FleetMarks>,
    /// Calm notes under the sentence ("Away mode is asked for").
    pub chips: Vec<String>,
}

impl Hero {
    fn render(&self) -> Markup {
        html! {
            div.hero {
                (charts::hero_field(self.marks.as_ref()))
                div.hero-say {
                    (badge(self.tone, &self.word))
                    h1 { (self.headline) }
                    p.lede { (self.lede) }
                    @if !self.chips.is_empty() {
                        ul.chips { @for c in &self.chips { li.chip { (line_mark(Tone::Info)) (c) } } }
                    }
                }
            }
        }
    }
}

/// What the footer says about sign-in where it is set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInFooter {
    /// Not signed in on this device.
    SignedOut,
    /// Signed in on this device.
    SignedIn,
}

impl Frame {
    /// Where the display switches come back to: this page, or `/` when it was not set.
    pub fn back(&self) -> &str {
        if crate::display::same_origin_path(&self.here) { &self.here } else { "/" }
    }
}

/// Which console a navigation entry belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Console {
    /// Both.
    Both,
    /// The live-shadow console only.
    Live,
    /// The offline console only.
    Offline,
}

/// One entry of the navigation.
#[derive(Clone, Copy, Debug)]
pub struct NavEntry {
    /// Key a page names as active.
    pub key: &'static str,
    /// Where it leads.
    pub href: &'static str,
    /// Its label.
    pub label: &'static str,
    /// Which console serves it.
    pub on: Console,
}

const fn entry(key: &'static str, href: &'static str, label: &'static str, on: Console) -> NavEntry {
    NavEntry { key, href, label, on }
}

/// The one navigation of both consoles (`UI-DESIGN.md` section 3). First the sections of the top
/// row, in the design's order: Overview, Machines, Traffic, AI & Models, Playbooks, Brief,
/// Settings. Then the pages "More" holds: Needs you, Cases, the older machine and input pages,
/// the connection table, the model check and the approval methods. The offline console lists
/// Machines and Brief only when it has something for them to read ([`Frame::desk`]). Its old
/// `/ai` address shows the Model page too.
pub const NAV: [NavEntry; 16] = [
    entry("overview", "/", "Overview", Console::Both),
    entry("machines", "/machines", "Machines", Console::Both),
    entry("network", "/network", "Traffic", Console::Both),
    entry("models", "/models", "AI & Models", Console::Both),
    entry("playbooks", "/playbooks", "Playbooks", Console::Both),
    entry("brief", "/brief", "Brief", Console::Both),
    entry("settings", "/settings", "Settings", Console::Both),
    entry("needs-you", "/needs-you", "Needs you", Console::Both),
    entry("cases", "/case-list", "Cases", Console::Both),
    entry("sensors", "/sensors", "Sensors", Console::Offline),
    entry("source", "/source", "Inputs", Console::Live),
    entry("notifications", "/notifications", "Notifications", Console::Live),
    entry("inventory", "/inventory", "Inventory", Console::Offline),
    entry("traffic", "/traffic", "Connections", Console::Offline),
    entry("model", "/model", "Model", Console::Both),
    entry("approvals", "/setup/approvals", "Approvals", Console::Offline),
];

/// The keys of the top row's sections, in order.
pub const PRIMARY: [&str; 7] = ["overview", "machines", "network", "models", "playbooks", "brief", "settings"];

/// Sections a phone's row shows before "More".
pub const BAR_ENTRIES: usize = 4;

/// The navigation of one console, in order (the top row's sections, then what "More" holds),
/// without what has to be configured first.
pub fn nav_entries(live: bool) -> Vec<&'static NavEntry> {
    configured_nav_entries(live, false)
}

/// The top row's sections of one console, in order.
pub fn primary_entries(live: bool) -> Vec<&'static NavEntry> {
    nav_entries(live).into_iter().filter(|e| PRIMARY.contains(&e.key)).collect()
}

fn configured_nav_entries(live: bool, desk: bool) -> Vec<&'static NavEntry> {
    let this = if live { Console::Live } else { Console::Offline };
    NAV.iter()
        .filter(|e| e.on == Console::Both || e.on == this)
        .filter(|e| !matches!(e.key, "machines" | "brief") || live || desk)
        .collect()
}

/// The drawn icon of a section of the top row.
fn nav_icon(key: &str) -> Option<charts::Icon> {
    use charts::Icon;
    Some(match key {
        "overview" => Icon::Overview,
        "machines" => Icon::Machines,
        "network" => Icon::Traffic,
        "models" => Icon::Ai,
        "playbooks" => Icon::Playbooks,
        "brief" => Icon::Brief,
        "settings" => Icon::Settings,
        _ => return None,
    })
}

/// Longest untrusted text shown inline unless a caller picks another bound.
pub const DEFAULT_TEXT_CHARS: usize = 300;

/// Said under fenced text that holds U+FFFD, so a replaced character is seen as replaced.
pub const REPLACED_NOTE: &str = "\u{fffd} stands for a character that could hide or reorder text; it is not shown as it was.";

/// Whether any of `texts` (already passed through [`safe_text`]) holds a replaced character.
pub fn any_replaced<'a>(texts: impl IntoIterator<Item = &'a str>) -> bool {
    texts.into_iter().any(|t| t.contains('\u{fffd}'))
}

/// Prepare untrusted text (case text, host names, model output) for display.
///
/// Maud escapes HTML, so markup in the text is inert. This additionally
/// removes characters that can disguise text on screen: every character of
/// [`is_hidden_char`] (controls including ANSI escape starts, direction marks,
/// zero-width and other invisible characters, tag characters) becomes U+FFFD,
/// so it is seen as replaced; line breaks become spaces, and the text is cut at
/// `limit` characters with a visible ellipsis.
pub fn safe_text(raw: &str, limit: usize) -> String {
    let mut out = String::new();
    for (count, c) in raw.chars().enumerate() {
        if count >= limit {
            out.push('…');
            break;
        }
        out.push(if c == '\n' || c == '\t' || c == '\r' { ' ' } else if is_hidden_char(c) { '\u{fffd}' } else { c });
    }
    out
}

/// A character that can hide, disguise or reorder text on screen, so text from a watched machine
/// or a model shows it as U+FFFD: controls (C0, DEL, C1); direction marks, embeddings, overrides
/// and isolates; every default-ignorable code point (zero-width characters and joiners, the soft
/// hyphen, the grapheme joiner, Hangul and Khmer fillers, Mongolian selectors, variation
/// selectors, word joiners and invisible operators, shorthand and musical format controls, tag
/// characters and the rest of plane 14's ignorable block); interlinear annotation marks; line and
/// paragraph separators; and characters that draw as blank without being a space (the Braille
/// blank, the halfwidth Hangul filler).
pub fn is_hidden_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00..=0x1f | 0x7f..=0x9f
            | 0x00ad | 0x034f | 0x061c
            | 0x115f | 0x1160 | 0x17b4 | 0x17b5 | 0x180b..=0x180f
            | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f
            | 0x2800 | 0x3164
            | 0xfe00..=0xfe0f | 0xfeff | 0xffa0 | 0xfff0..=0xfffb
            | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a
            | 0xe0000..=0xe0fff
    )
}

/// Status messages after a POST/redirect (fixed text only).
pub fn message_text(code: &str) -> &'static str {
    match code {
        "signed_in" => "Signed in.",
        "signed_out" => "Signed out.",
        "updated" => "Operator metadata updated.",
        "approve_accepted" => "Request accepted for processing; isolation is not yet confirmed. Refresh status.",
        "release_requested" => "Release requested; release is not yet confirmed. Refresh status.",
        "plan_invalid" => "Invalid plan response. Refresh status.",
        "status_stale" => "Refresh response status before planning.",
        other => reason_text(other),
    }
}

/// The shape of the small mark that goes with a tone, so meaning never rests on colour alone.
/// The stylesheet draws each shape from borders (`.mark-ok` a tick, `.mark-bad` a cross,
/// `.mark-warn` a triangle, `.mark-unknown` an open ring, `.mark-info` a short bar) in the
/// tone's colour: no character, so no emoji font can draw it. Information has none on a status:
/// it is neither good nor bad.
pub const fn tone_mark(tone: Tone) -> Option<&'static str> {
    match tone {
        Tone::Ok => Some("mark-ok"),
        Tone::Warn => Some("mark-warn"),
        Tone::Bad | Tone::Critical => Some("mark-bad"),
        Tone::Unknown => Some("mark-unknown"),
        Tone::Info => None,
    }
}

/// Characters an older label may still start with as its mark. They are dropped: the console
/// draws the mark itself.
const OLD_MARKS: [char; 7] = ['\u{2714}', '\u{2713}', '\u{25b2}', '\u{2716}', '?', '\u{26a0}', '\u{203c}'];

/// `label` without a mark character in front (the console draws marks itself).
pub fn unmarked(label: &str) -> &str {
    match label.strip_prefix(OLD_MARKS) {
        Some(rest) if rest.starts_with(' ') => rest.trim_start(),
        _ => label,
    }
}

/// A drawn mark: an empty element the stylesheet shapes. Decoration only; the words beside it
/// carry the meaning.
fn drawn(class: &str) -> Markup {
    html! { span class={ "mark " (class) } aria-hidden="true" {} }
}

/// A status: its words in its colour with its drawn mark, inline in the text. Never a pill.
pub fn badge(tone: Tone, label: &str) -> Markup {
    html! { span class={ "status " (tone.class()) } { @if let Some(m) = tone_mark(tone) { (drawn(m)) } (unmarked(label)) } }
}

/// The mark alone, for a sentence that already says what is wrong.
pub fn mark(tone: Tone) -> Markup {
    html! { @if let Some(m) = tone_mark(tone) { (drawn(m)) } }
}

/// A mark for every tone, information included (a short bar): for lines that always carry one,
/// such as Today's five answers.
pub fn line_mark(tone: Tone) -> Markup {
    drawn(tone_mark(tone).unwrap_or("mark-info"))
}

/// Untrusted or optional text with a visible fallback.
pub fn text_or(value: Option<&Json>, fallback: &str) -> String {
    match value {
        Some(Json::String(s)) if !s.is_empty() => s.clone(),
        Some(Json::Number(n)) => n.to_string(),
        Some(Json::Bool(b)) => b.to_string(),
        _ => fallback.to_owned(),
    }
}

/// [`text_or`] with "Unavailable".
pub fn text(value: Option<&Json>) -> String {
    text_or(value, UNAVAILABLE)
}

/// A notice box.
pub fn notice(tone: Tone, title: &str, body: &str) -> Markup {
    html! {
        div class={ "notice " (tone.class()) } role=(if tone == Tone::Bad { "alert" } else { "status" }) {
            strong { (mark(tone)) (unmarked(title)) } @if !body.is_empty() { " " (body) }
        }
    }
}

/// A card section.
pub fn card(title: &str, sub: Option<&str>, body: Markup) -> Markup {
    html! {
        section.card aria-label=(title) {
            header.card-head {
                h2 { (title) }
                @if let Some(s) = sub { p.card-sub { (s) } }
            }
            (body)
        }
    }
}

/// A collapsed section. Plain heading, no script: `<details>` opens on tap.
/// The id sits on the `<details>` itself so in-page links still land on it.
/// Never fold a warning that says something is unverified, untested or
/// unknown: render those outside, where they stay visible.
pub fn fold(id: Option<&str>, title: &str, body: Markup) -> Markup {
    html! {
        details.fold id=[id] {
            summary { (title) }
            div.fold-body { (body) }
        }
    }
}

/// A key/value list.
pub fn kv(rows: Vec<(&str, Markup)>) -> Markup {
    html! {
        dl.kv { @for (k, v) in rows { div.kv-row { dt { (k) } dd { (v) } } } }
    }
}

/// A key/value list from plain strings.
pub fn kv_text(rows: Vec<(&str, String)>) -> Markup {
    kv(rows.into_iter().map(|(k, v)| (k, html! { (v) })).collect())
}

/// A stat tile, optionally linked.
pub fn stat(label: &str, value: &str, note: Option<&str>, tone: Option<Tone>, href: Option<&str>) -> Markup {
    let class = match tone {
        Some(t) => format!("stat {}", t.class()),
        None => "stat".to_owned(),
    };
    let inner = html! {
        dl { dt { (label) } dd { span.stat-value { @if let Some(t) = tone { (mark(t)) } (unmarked(value)) } @if let Some(n) = note { span.stat-note { (n) } } } }
    };
    html! {
        div class=(class) {
            @if let Some(h) = href { a href=(h) { (inner) } } @else { (inner) }
        }
    }
}

/// A bounded meter (no inline style; `<meter>` is CSP-safe).
pub fn meter(label: &str, pct: Option<f64>, detail: &str) -> Markup {
    named_meter(label, pct, detail, None)
}

/// Names longer than this many characters also carry a `title` with the same bounded text, a
/// convenience for a name that wraps (Wave 30E); the visible text is always the whole of it.
pub const LONG_NAME_CHARS: usize = 24;

/// The `title` of a machine's name: the same bounded value, only when it is long.
pub fn long_name(shown: &str) -> Option<&str> {
    (shown.chars().count() > LONG_NAME_CHARS).then_some(shown)
}

/// [`meter`] whose label is a machine's name: a long one is titled on its own span, never on the
/// number or the bar beside it (the black boxes' storage rows, Wave 30E).
pub fn named_meter(label: &str, pct: Option<f64>, detail: &str, title: Option<&str>) -> Markup {
    html! {
        div.meter-row {
            div.meter-label { span title=[title] { (label) } span.num { (detail) } }
            @if let Some(p) = pct { meter min="0" max="100" low="0" high="80" optimum="0" value=(format!("{p:.1}")) aria-label=(format!("{label} {p:.0} percent")) {} }
        }
    }
}

/// The shared background layer: faint contour lines and gold traces, the same bytes on every
/// page. Classes only, no `style`; the stylesheet moves it, and only under
/// `[data-motion="on"]` when the device allows motion.
fn field() -> Markup {
    use crate::assets::{FIELD_CONTOURS, FIELD_PADS, FIELD_TRACES};
    html! {
        svg.field viewBox="0 0 1200 900" preserveAspectRatio="xMidYMid slice" aria-hidden="true" focusable="false" {
            g.field-contours { @for d in FIELD_CONTOURS { path d=(d) {} } }
            g.field-traces {
                @for d in FIELD_TRACES { path.trace d=(d) {} path.pulse d=(d) {} }
                @for (x, y) in FIELD_PADS { circle.pad cx=(x) cy=(y) r="6" {} }
            }
        }
    }
}

/// The brand mark, the same shapes as the favicon.
fn brand_mark() -> Markup {
    html! {
        svg.brand-mark viewBox="0 0 64 64" aria-hidden="true" focusable="false" {
            path d="M32 8 51 15V30C51 43 43 51.5 32 56C21 51.5 13 43 13 30V15Z" {}
            circle cx="32" cy="31" r="5.5" {}
        }
    }
}

/// The two display switches in the footer: light or dark (the dark finish, or Obsidian Rail +
/// Ivory from it), keeping the accent and motion, and pause or resume.
fn display_switches(frame: &Frame) -> Markup {
    use crate::display::{Finish, Motion, link};
    let d = frame.display;
    let here = frame.back();
    html! {
        div.display {
            @match d.finish {
                Finish::Dark => a.to-light href=(link("finish", Finish::Split.word(), here)) aria-label="Light finish" { "Light" },
                Finish::Split | Finish::Studio => a.to-dark href=(link("finish", Finish::Dark.word(), here)) aria-label="Dark finish" { "Dark" },
            }
            @match d.motion {
                Motion::On => a href=(link("motion", "paused", here)) aria-label="Pause motion" { "Pause" },
                Motion::Paused => a href=(link("motion", "on", here)) aria-label="Resume motion" { "Resume" },
            }
        }
    }
}

/// One choice of a picker: a link to it, or the current one marked and not a link.
fn pick(current: bool, href: String, class: &str, label: Markup) -> Markup {
    html! {
        li {
            @if current { span class={ (class) " current" } aria-current="true" { (label) } }
            @else { a class=(class) href=(href) { (label) } }
        }
    }
}

/// The three Black & Ivory finishes as miniature previews, each a plain link (`GET /display`) or
/// the current one, marked with a check and its word. `ctx` keeps the ids apart where the picker
/// is drawn more than once on a page.
pub fn finish_cards(d: crate::display::Display, here: &str, ctx: &str) -> Markup {
    use crate::display::{Finish, link};
    let label = format!("{ctx}-finish");
    html! {
        p.picker-label id=(label) { "Finish" }
        ul.finish-cards aria-labelledby=(label) {
            @for f in Finish::ALL {
                @let current = d.finish == f;
                (pick(current, link("finish", f.word(), here), &format!("finish-card finish-{}", f.word()), html! {
                    span.finish-mini aria-hidden="true" {
                        span.mini-rail { span.mini-tick {} span.mini-tick {} span.mini-tick {} }
                        span.mini-work { span.mini-plate {} span.mini-plate.mini-wide {} span.mini-dot {} }
                    }
                    span.finish-name { (f.name()) }
                    span.finish-about { (f.about()) }
                    // Wave 32: now on every page by default, so the choice in force is said in a
                    // neutral pill, never with the good-status tick that pages keep for real health.
                    @if current { span.finish-now { "Current" } }
                }))
            }
        }
    }
}

/// The three Black & Ivory accents, each a named swatch.
pub fn accent_swatches(d: crate::display::Display, here: &str, ctx: &str) -> Markup {
    use crate::display::{Accent, link};
    let label = format!("{ctx}-accent");
    html! {
        p.picker-label id=(label) { "Accent" }
        ul.pills.accent-swatches aria-labelledby=(label) {
            @for a in Accent::ALL {
                @let current = d.accent == a;
                (pick(current, link("accent", a.word(), here), "pill", html! {
                    span class={ "accent-dot accent-" (a.word()) } aria-hidden="true" {}
                    span { (a.name()) }
                    @if current { span.sr { ", current" } }
                }))
            }
        }
    }
}

/// The motion pills, Live and Paused.
fn motion_pills(d: crate::display::Display, here: &str, label: &str) -> Markup {
    use crate::display::{Motion, link};
    html! {
        p.picker-label id=(label) { "Motion" }
        ul.pills aria-labelledby=(label) {
            @for m in Motion::ALL {
                (pick(d.motion == m, link("motion", m.word(), here), "pill", html! { (m.name()) }))
            }
        }
    }
}

/// The whole look, Black & Ivory: its three finishes, three accents and motion. Plain links, no
/// form, no script, no inline style; the choice in force is marked and is not a link.
pub fn look_picker(d: crate::display::Display, here: &str, ctx: &str) -> Markup {
    html! {
        div.look-picker {
            div.look-ivory {
                p.look-family { "Black & Ivory" }
                (finish_cards(d, here, ctx))
                (accent_swatches(d, here, ctx))
            }
            div.look-motion {
                (motion_pills(d, here, &format!("{ctx}-motion")))
                p.fine { "A device that asks for reduced motion is always still, whatever is chosen here." }
            }
            p.fine { "Kept in this browser only. It changes nothing on the manager." }
        }
    }
}

/// The Theme picker: a fold in the header with Black & Ivory's finishes, accents and motion.
/// Plain links (`GET /display`), no form, no script: the current choice is marked
/// `aria-current` and is not a link.
pub fn theme_picker(d: crate::display::Display, here: &str) -> Markup {
    let summary = format!("Theme: Black & Ivory, {}, {}", d.finish.name(), d.accent.name());
    html! {
        details.theme-picker {
            summary aria-label=(summary) {
                span class={ "swatch swatch-ivory accent-" (d.accent.word()) } aria-hidden="true" {}
                span.picker-word { "Theme" }
            }
            div.picker-panel {
                p.picker-label { "Black & Ivory" }
                (finish_cards(d, here, "picker"))
                (accent_swatches(d, here, "picker"))
                (motion_pills(d, here, "picker-motion"))
                p.fine { "Kept in this browser only. It changes nothing on the manager. " a href="/settings?tab=theme" { "All looks" } }
            }
        }
    }
}

/// The navigation: one list, in the header. Its row holds the sections of [`PRIMARY`], each
/// with its drawn icon (decoration: the link is the word), and "More", a fold that opens under
/// the row with every other page. On a phone the row shows the first four sections and "More"
/// holds the rest of them too; from the iPad width every section is in the row.
fn site_nav(frame: &Frame) -> Markup {
    let entries = configured_nav_entries(frame.live, frame.desk);
    let (primary, more): (Vec<&NavEntry>, Vec<&NavEntry>) = entries.into_iter().partition(|e| PRIMARY.contains(&e.key));
    let (bar, wide) = primary.split_at(primary.len().min(BAR_ENTRIES));
    let item = |e: &NavEntry| {
        let current = (e.key == frame.nav).then_some("page");
        if e.key == "needs-you" {
            html! { a href=(e.href) aria-current=[current] aria-label=(frame.needs.spoken()) { (frame.needs.label()) } }
        } else {
            html! { a href=(e.href) aria-current=[current] { (e.label) } }
        }
    };
    let cell = |e: &NavEntry| html! { @if let Some(i) = nav_icon(e.key) { (charts::icon(i)) } (item(e)) };
    html! {
        nav.sitenav aria-label="Sections" {
            ul {
                @for e in bar { li { (cell(e)) } }
                @for e in wide { li.nav-wide { (cell(e)) } }
                li.nav-more {
                    details {
                        summary { "More" }
                        ul {
                            @for e in wide { li.nav-narrow { (item(e)) } }
                            @for e in &more { li { (item(e)) } }
                        }
                    }
                }
            }
        }
    }
}

/// What waits for the owner, at the end of the header's first row: only when something does.
fn needs_chip(frame: &Frame) -> Markup {
    use needs_you::NeedsCount;
    let words = match frame.needs {
        NeedsCount::Known(n) if n > 0 => format!("{n} waiting"),
        NeedsCount::AtLeast(n) if n > 0 => format!("{n}+ waiting"),
        _ => return html! {},
    };
    // Wave 32: the count is its own pill, so the rail can draw "Needs you" beside it as a nav row
    // with a right-aligned badge; on a phone the pill alone sits in the brand line.
    html! { a.needs-chip href="/needs-you" aria-label=(frame.needs.spoken()) { span.needs-pill { (drawn("mark-warn")) (words) } } }
}

/// Wrap a page body in the console frame.
pub fn layout(frame: &Frame, body: Markup) -> Markup {
    let d = frame.display;
    html! {
        (DOCTYPE)
        // Wave 37B: every page is Black & Ivory, its rail shell named by the look, the finish's
        // light or dark, the motion, the finish and the accent.
        html lang="en" data-look="ivory" data-theme=(d.theme().word()) data-motion=(d.motion.word())
            data-finish=(d.finish.word()) data-accent=(d.accent.word()) {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover";
                meta name="referrer" content=(crate::server::REFERRER_POLICY);
                meta name="color-scheme" content=(d.theme().word());
                meta name="theme-color" content=(d.finish.bar_color());
                @if let Some(r) = frame.refresh { meta http-equiv="refresh" content=(r); }
                title { (frame.title) " · SpudGuard" }
                link rel="stylesheet" href="/static/console.css";
                link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48";
                link rel="icon" href="/favicon.svg" type="image/svg+xml";
                link rel="apple-touch-icon" href="/apple-touch-icon.png";
                link rel="manifest" href="/manifest.webmanifest";
            }
            body {
                (field())
                (charts::defs())
                a.skip-link href="#main" { "Skip to content" }
                // The shell (Wave 31): one grid around the header, the page and the footer. In
                // Black & Ivory the header is a rail beside the page from the desktop width.
                div.console-shell {
                header.site-header {
                    div.brand-line {
                        p.brand { (brand_mark()) span.brand-name { "SpudGuard" } span.brand-sub { "Home network defense" } }
                        @if let Some(m) = &frame.mode { (m.render_with_controls(frame.change_controls)) }
                        (needs_chip(frame))
                        (theme_picker(frame.display, frame.back()))
                    }
                    (site_nav(frame))
                }
                main id="main" {
                    @if let Some(b) = frame.banner { p.banner role="status" { strong { (b) } } }
                    @match &frame.hero {
                        Some(hero) => (hero.render()),
                        None => header.page-head {
                            h1 { (frame.title) }
                            @if let Some(s) = &frame.sub { p.lede { (s) } }
                        },
                    }
                    @if let Some(m) = frame.message { p.notice.tone-info role="status" { (message_text(m)) } }
                    (body)
                }
                footer.site-footer {
                    @if let Some(state) = frame.sign_in {
                        p.footer-sign-in {
                            @match state {
                                SignInFooter::SignedIn => { "Signed in on this device. " a href="/settings#sign-in" { "Sign out on Settings" } "." }
                                SignInFooter::SignedOut => { a href=(format!("/sign-in?back={}", crate::display::percent_encode(frame.back()))) { "Sign in" } " to answer about cases." }
                            }
                        }
                    }
                    @if let Some(op) = &frame.operator {
                        section.operator-session aria-label="Operator access" {
                            p { "Signed in as " (op.actor) "." }
                            form method="post" action="/operator/logout" {
                                input type="hidden" name="csrf" value=(op.csrf);
                                button.button type="submit" { "Sign out" }
                            }
                        }
                    } @else if frame.operator_enabled {
                        section.operator-session aria-label="Operator access" {
                            p { a href="/operator/login" { "Sign in" } " with a one-use ticket from the local defense-console-login command." }
                        }
                    }
                    p.footer-line {
                        @if frame.operator_enabled || frame.sign_in.is_some() { "Read-only unless you are signed in." } @else { "Read-only." }
                        " Times in UTC. Model output is advice, never an instruction."
                    }
                    (display_switches(frame))
                }
                }
            }
        }
    }
}

/// An error page (status code chosen by the caller).
pub fn error_page(frame: &Frame, reason: &str) -> Markup {
    layout(
        frame,
        html! {
            div.notice.tone-bad role="alert" {
                strong { (mark(Tone::Bad)) "Live data unavailable." } " " (reason_text(reason))
                " Synthetic data is never substituted for a failed live request."
                p.fine { "Code: " code { (reason) } }
            }
        },
    )
}

/// The sign-in page (paste the one-use ticket; no file API without JS).
pub fn login_page(frame: &Frame) -> Markup {
    let body = html! {
        @if let Some(op) = &frame.operator {
            (card("Operator access", None, html! {
                p { "Signed in as " (op.actor) ". Sessions expire after one hour, or after ten idle minutes." }
                form method="post" action="/operator/logout" {
                    input type="hidden" name="csrf" value=(op.csrf);
                    button.button type="submit" { "Sign out" }
                }
            }))
        } @else if frame.operator_enabled {
            (card("Sign in", Some("One-use ticket from the SSH-authenticated local command. It expires after three minutes."), html! {
                form method="post" action="/operator/login" autocomplete="off" {
                    label for="ticket" { "Ticket" }
                    input #ticket type="password" name="ticket" minlength="43" maxlength="43" required autocomplete="off" spellcheck="false";
                    button.button type="submit" { "Sign in" }
                }
                p.fine { "The ticket is never stored by the browser or this page. Mint one with the local defense-console-login command." }
            }))
        } @else {
            (notice(Tone::Info, "Operator access is not enabled.", "Evidence remains read-only."))
        }
    };
    layout(frame, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_text_defangs_display_tricks_and_bounds_length() {
        assert_eq!(safe_text("plain text", 50), "plain text");
        // ANSI escape start, NUL, DEL and C1 controls become visible replacement marks.
        assert_eq!(safe_text("a\u{1b}[31mb\u{0}c\u{7f}d\u{85}e", 50), "a\u{fffd}[31mb\u{fffd}c\u{fffd}d\u{fffd}e");
        // Bidi overrides and zero-width characters cannot reorder or hide text.
        assert_eq!(safe_text("a\u{202e}b\u{2066}c\u{200b}d\u{feff}e\u{061c}f", 50), "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e\u{fffd}f");
        // Review F5: every other invisible or look-alike class is shown as replaced too: the soft
        // hyphen, the grapheme joiner, Hangul and Khmer fillers, Mongolian selectors, variation
        // selectors, interlinear marks, the Braille blank, format controls, and tag characters.
        for c in ['\u{ad}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{17b4}', '\u{17b5}', '\u{180b}', '\u{180e}', '\u{180f}',
                  '\u{2800}', '\u{3164}', '\u{fe00}', '\u{fe0f}', '\u{ffa0}', '\u{fff9}', '\u{fffb}', '\u{1bca0}', '\u{1d173}',
                  '\u{e0001}', '\u{e0041}', '\u{e007f}', '\u{e0100}', '\u{e01ef}'] {
            assert_eq!(safe_text(&format!("a{c}b"), 50), "a\u{fffd}b", "U+{:04X}", c as u32);
            assert!(is_hidden_char(c), "U+{:04X}", c as u32);
        }
        // A line made only of tag characters shows as replaced marks, not as an empty line.
        assert_eq!(safe_text("\u{e0068}\u{e0069}", 50), "\u{fffd}\u{fffd}");
        // Ordinary letters, accents, emoji and other scripts are kept.
        for kept in ["é", "ß", "Ж", "中", "ك", "🙂", "a\u{301}"] {
            assert_eq!(safe_text(kept, 50), kept);
        }
        // Line breaks cannot fake a new log line.
        assert_eq!(safe_text("one\r\ntwo\nthree\tfour", 50), "one  two three four");
        // Cut by characters (never mid-codepoint), with a visible ellipsis.
        assert_eq!(safe_text("héllo wörld", 5), "héllo…");
        assert_eq!(safe_text("abc", 3), "abc");
        assert_eq!(safe_text("abcd", 3), "abc…");
        assert_eq!(safe_text("", 3), "");
        assert_eq!(safe_text("anything", 0), "…");
    }

    #[test]
    fn layout_has_one_nav_one_footer_line_a_banner_slot_and_no_form_by_default() {
        let frame = Frame { title: "T".into(), nav: "overview", banner: Some("Sample data"), ..Default::default() };
        let html = layout(&frame, html! { p { "x" } }).into_string();
        assert_eq!(html.matches("<nav").count(), 1);
        assert_eq!(html.matches("<h1>").count(), 1);
        assert_eq!(html.matches("Times in UTC").count(), 1);
        assert!(html.contains("Sample data") && html.contains("class=\"sitenav\""));
        for forbidden in ["<form", "<button", "<input", "<script", "<style", " style=", "badge"] {
            assert!(!html.contains(forbidden), "{forbidden}");
        }
        // The top row in the design's order, then what "More" holds. The offline console lists
        // Machines and Brief only with something for them to read.
        let offline: Vec<&str> = nav_entries(false).iter().map(|e| e.href).collect();
        assert_eq!(offline, ["/", "/network", "/models", "/playbooks", "/settings", "/needs-you", "/case-list", "/sensors", "/inventory", "/traffic", "/model", "/setup/approvals"]);
        let desk: Vec<&str> = configured_nav_entries(false, true).iter().map(|e| e.href).take(7).collect();
        assert_eq!(desk, ["/", "/machines", "/network", "/models", "/playbooks", "/brief", "/settings"]);
        // The live-shadow console lists its own pages, and only those, in the same order.
        let live: Vec<&str> = nav_entries(true).iter().map(|e| e.href).collect();
        assert_eq!(live, ["/", "/machines", "/network", "/models", "/playbooks", "/brief", "/settings", "/needs-you", "/case-list", "/source", "/notifications", "/model"]);
        let top: Vec<&str> = primary_entries(true).iter().map(|e| e.label).collect();
        assert_eq!(top, ["Overview", "Machines", "Traffic", "AI & Models", "Playbooks", "Brief", "Settings"]);
        let frame = Frame { title: "T".into(), nav: "cases", live: true, ..Default::default() };
        let html = layout(&frame, html! { p { "x" } }).into_string();
        for href in live {
            assert!(html.contains(&format!("href=\"{href}\"")));
        }
        assert!(!html.contains("/sensors") && !html.contains("/inventory") && html.contains("aria-current=\"page\""));
        // The row shows four sections on a phone; "More" holds the other three and every other
        // page, Settings before them.
        let more = html.find("class=\"nav-more\"").unwrap();
        assert!(html[more..].contains("<li class=\"nav-narrow\"><a href=\"/playbooks\">Playbooks</a></li><li class=\"nav-narrow\"><a href=\"/brief\">Brief</a></li><li class=\"nav-narrow\"><a href=\"/settings\">Settings</a></li>"));
        assert!(html[more..].contains("<li><a href=\"/notifications\">Notifications</a></li><li><a href=\"/model\">Model</a></li></ul>"));
        // A section's icon is decoration beside its link, never inside it: the link is the word.
        assert!(html.contains("</svg><a href=\"/machines\">Machines</a></li>") && html.contains("<a href=\"/models\">AI &amp; Models</a>"));
        assert_eq!(html.matches("<svg class=\"ic\"").count(), 7);
    }

    #[test]
    fn needs_you_shows_its_count_in_words_beside_the_label() {
        use needs_you::NeedsCount;
        for (needs, label, spoken) in [
            (NeedsCount::Known(3), "Needs you, 3", "Needs you, 3 waiting"),
            (NeedsCount::Known(0), "Needs you", "Needs you, nothing waiting"),
            (NeedsCount::AtLeast(2), "Needs you, 2+", "Needs you, at least 2 waiting"),
            (NeedsCount::AtLeast(0), "Needs you, ?", "Needs you, count unknown"),
        ] {
            let html = layout(&Frame { title: "T".into(), live: true, needs, ..Default::default() }, html! {}).into_string();
            assert!(html.contains(&format!("<li><a href=\"/needs-you\" aria-label=\"{spoken}\">{label}</a></li>")), "{label}");
        }
    }

    #[test]
    fn the_row_has_four_sections_on_a_phone_then_more_with_the_rest() {
        let frame = Frame { title: "T".into(), nav: "model", desk: true, ..Default::default() };
        let html = layout(&frame, html! {}).into_string();
        let nav = &html[html.find("<nav class=\"sitenav\"").unwrap()..html.find("</nav>").unwrap()];
        let (bar, fold) = nav.split_at(nav.find("class=\"nav-more\"").unwrap());
        for href in ["/", "/machines", "/network", "/models"] {
            assert!(bar.contains(&format!("</svg><a href=\"{href}\"")) && !bar.contains(&format!("<li class=\"nav-wide\"><svg class=\"ic\" viewBox=\"0 0 20 20\" aria-hidden=\"true\" focusable=\"false\"></svg><a href=\"{href}\"")), "{href}");
        }
        for href in ["/playbooks", "/brief", "/settings"] {
            assert_eq!(bar.matches(&format!("<a href=\"{href}\"")).count(), 1, "{href}");
            assert!(bar[..bar.find(&format!("<a href=\"{href}\"")).unwrap()].rfind("<li class=\"nav-wide\">").is_some(), "{href}");
            assert!(fold.contains(&format!("<li class=\"nav-narrow\"><a href=\"{href}\"")), "{href}");
        }
        for href in ["/needs-you", "/case-list", "/sensors", "/inventory", "/traffic", "/model", "/setup/approvals"] {
            assert!(!bar.contains(&format!("href=\"{href}\"")) && fold.contains(&format!("<li><a href=\"{href}\"")), "{href}");
        }
        assert!(fold.contains("<summary>More</summary>") && fold.contains("<a href=\"/model\" aria-current=\"page\">Model</a>"));
        // What waits is said in the header's first row only when something does.
        assert!(!html.contains("needs-chip"));
        let waiting = layout(&Frame { needs: needs_you::NeedsCount::AtLeast(2), ..Default::default() }, html! {}).into_string();
        assert!(waiting.contains("<a class=\"needs-chip\" href=\"/needs-you\" aria-label=\"Needs you, at least 2 waiting\"><span class=\"needs-pill\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>2+ waiting</span></a>"));
    }

    #[test]
    fn more_keeps_no_padding_of_its_own_wherever_the_row_pads_its_items() {
        let css = crate::assets::STYLESHEET;
        // From 48rem "More" is unpadded by a rule that outranks ".sitenav li" by its class, so
        // neither that width's padding of the row's items nor the wider one at 58rem reaches it.
        let unpad = "\n  .sitenav li.nav-more { margin-left: auto; padding: 0; }";
        let at = css.find(unpad).unwrap_or_else(|| panic!("no {unpad:?}"));
        let wide = css.find("@media (min-width: 48rem) {").unwrap();
        let wider = css.find("@media (min-width: 58rem) {").unwrap();
        assert!(wide < at && at < wider, "the rule is in the 48rem block");
        assert!(css[wider..].contains("\n  .sitenav li { gap: 7px; padding: 0 10px; }"));
        // No rule of "More" alone, which ".sitenav li" outranks whatever its place.
        assert!(!css.contains("\n  .nav-more {") && !css.contains("\n.nav-more {"));
    }

    #[test]
    fn a_hero_carries_the_one_heading_in_place_of_the_page_head() {
        let hero = Hero { tone: Tone::Warn, word: "Needs a look".into(), headline: "Quiet, with <b>1</b> thing".into(), lede: "9 of 10 sensors are reporting.".into(), marks: Some(charts::FleetMarks { ok: 9, unknown: 1, ..Default::default() }), chips: vec!["Away mode is asked for".into()] };
        let html = layout(&Frame { title: "Today".into(), banner: Some("Sample data"), hero: Some(hero), ..Default::default() }, html! {}).into_string();
        assert_eq!(html.matches("<h1>").count(), 1);
        assert!(html.contains("<title>Today · SpudGuard</title>") && !html.contains("class=\"page-head\""));
        // The banner still opens the page, before the heading; a headline is text, never markup.
        assert!(html.contains("<main id=\"main\"><p class=\"banner\" role=\"status\"><strong>Sample data</strong></p><div class=\"hero\"><div class=\"fieldbox\" aria-hidden=\"true\">"));
        assert!(html.contains("<h1>Quiet, with &lt;b&gt;1&lt;/b&gt; thing</h1><p class=\"lede\">9 of 10 sensors are reporting.</p>"));
        assert!(html.contains("<span class=\"status tone-warn\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>Needs a look</span>"));
        assert!(html.contains("<li class=\"chip\"><span class=\"mark mark-info\" aria-hidden=\"true\"></span>Away mode is asked for</li>"));
    }

    #[test]
    fn every_status_has_its_words_and_a_drawn_mark_unless_it_is_information() {
        for (tone, shape) in [(Tone::Ok, "mark-ok"), (Tone::Warn, "mark-warn"), (Tone::Bad, "mark-bad"), (Tone::Critical, "mark-bad"), (Tone::Unknown, "mark-unknown")] {
            let html = badge(tone, "words").into_string();
            assert_eq!(html, format!("<span class=\"status {}\"><span class=\"mark {shape}\" aria-hidden=\"true\"></span>words</span>", tone.class()));
        }
        assert_eq!(badge(Tone::Info, "Shadow").into_string(), "<span class=\"status tone-info\">Shadow</span>");
        // A label that still carries an old mark character loses it: the mark is drawn.
        assert_eq!(badge(Tone::Ok, "\u{2714} Reporting").into_string(), "<span class=\"status tone-ok\"><span class=\"mark mark-ok\" aria-hidden=\"true\"></span>Reporting</span>");
        assert_eq!(unmarked("? Unknown"), "Unknown");
        assert_eq!(unmarked("?x"), "?x");
        assert!(notice(Tone::Warn, "Old.", "x").into_string().contains("<strong><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>Old.</strong>"));
        assert!(stat("L", "83%", None, Some(Tone::Warn), None).into_string().contains("<span class=\"mark mark-warn\" aria-hidden=\"true\"></span>83%</span>"));
        assert_eq!(line_mark(Tone::Info).into_string(), "<span class=\"mark mark-info\" aria-hidden=\"true\"></span>");
    }

    #[test]
    fn the_display_choice_reaches_the_page_and_its_switches_come_back_here() {
        use crate::display::{Accent, Display, Finish, Motion};
        let frame = |finish, accent, motion| Frame {
            title: "T".into(), display: Display::new(finish, accent, motion), here: "/case-list?page=2".into(), ..Default::default()
        };
        let back = "back=%2Fcase-list%3Fpage%3D2";
        let dark = layout(&frame(Finish::Dark, Accent::Gold, Motion::On), html! {}).into_string();
        assert!(dark.contains("<html lang=\"en\" data-look=\"ivory\" data-theme=\"dark\" data-motion=\"on\" data-finish=\"dark\" data-accent=\"gold\">"), "{dark}");
        assert!(dark.contains("<meta name=\"color-scheme\" content=\"dark\"><meta name=\"theme-color\" content=\"#0c0d0e\">"));
        // The picker: every finish, accent and motion but the current ones is a link back here;
        // the current ones are marked and are no link. No form, no select, no script, no inline
        // style, and nothing of the Classic palettes.
        for f in Finish::ALL {
            assert_eq!(dark.contains(&format!("href=\"/display?finish={}&amp;{back}\"", f.word())), f != Finish::Dark, "{f:?}");
        }
        for a in Accent::ALL {
            assert_eq!(dark.contains(&format!("href=\"/display?accent={}&amp;{back}\"", a.word())), a != Accent::Gold, "{a:?}");
        }
        assert!(dark.contains("<span class=\"finish-card finish-dark current\" aria-current=\"true\">"));
        assert!(dark.contains("<span class=\"pill current\" aria-current=\"true\"><span class=\"accent-dot accent-gold\""));
        assert!(dark.contains("<span class=\"pill current\" aria-current=\"true\">Live</span>") && dark.contains(&format!("href=\"/display?motion=paused&amp;{back}\"")));
        assert!(dark.contains("<span class=\"swatch swatch-ivory accent-gold\" aria-hidden=\"true\"></span>"));
        assert!(dark.contains("<details class=\"theme-picker\">") && !dark.contains("<select") && !dark.contains("<script") && !dark.contains(" style="));
        for never in ["data-palette", "Classic", "display?palette=", "display?theme=", "&amp;theme=", "swatch-sentinel", "swatch-harvest", "swatch-amethyst", "swatch-graphite", "mode-mark mode-", "follows this device", "Moving"] {
            assert!(!dark.contains(never), "{never}");
        }
        // The footer's light or dark switch moves between the dark finish and Obsidian Rail +
        // Ivory, keeping the accent and motion; pause and resume keep the look.
        assert!(dark.contains(&format!("<a class=\"to-light\" href=\"/display?finish=split&amp;{back}\" aria-label=\"Light finish\">Light</a>")));
        let studio = layout(&frame(Finish::Studio, Accent::Ink, Motion::Paused), html! {}).into_string();
        assert!(studio.contains("data-look=\"ivory\" data-theme=\"light\" data-motion=\"paused\" data-finish=\"studio\" data-accent=\"ink\""));
        assert!(studio.contains("<meta name=\"color-scheme\" content=\"light\"><meta name=\"theme-color\" content=\"#f4f1ea\">"));
        assert!(studio.contains(&format!("<a class=\"to-dark\" href=\"/display?finish=dark&amp;{back}\" aria-label=\"Dark finish\">Dark</a>")));
        assert!(studio.contains(&format!("href=\"/display?motion=on&amp;{back}\" aria-label=\"Resume motion\"")));
        // The default page is Obsidian Rail + Ivory with Cobalt, moving.
        let default = layout(&Frame::default(), html! {}).into_string();
        assert!(default.contains("<html lang=\"en\" data-look=\"ivory\" data-theme=\"light\" data-motion=\"on\" data-finish=\"split\" data-accent=\"cobalt\">"));
        // An unset or strange `here` comes back to the home page.
        let bare = layout(&Frame { here: "//evil".into(), ..Default::default() }, html! {}).into_string();
        assert!(bare.contains("back=%2F\"") && !bare.contains("evil"));
        // The background is the same bytes whatever the choice.
        let field = |page: &str| page[page.find("<svg class=\"field\"").unwrap()..page.find("</svg>").unwrap()].to_owned();
        assert_eq!(field(&dark), field(&studio));
        assert_eq!(field(&dark), field(&default));
    }
}

pub mod approval_setup;
